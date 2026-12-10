// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tagwright/beacon/internal/clock"
	"github.com/tagwright/beacon/internal/config"
	"github.com/tagwright/beacon/internal/policy"
	"github.com/tagwright/beacon/internal/spool"
	"github.com/tagwright/core/runtime"
	"github.com/tagwright/core/runtime/runtimetest"
	"github.com/tagwright/courier"
)

// The health recovery tests drive the real Run, the real pipeline and the
// shared runtime fake. Docker sends health_status: healthy on every change into
// healthy, a container start reaching healthy included, so only a healthy
// transition that follows an unhealthy one may page "recovered".

const recoveredWeb = "recovered: container web healthy"

// titleDeliverer records the title of every delivered notification.
type titleDeliverer struct {
	mu     sync.Mutex
	titles []string
}

func (d *titleDeliverer) Deliver(_ context.Context, _ string, n courier.Notification) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.titles = append(d.titles, n.Title)
	return nil
}

func (d *titleDeliverer) count(title string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, t := range d.titles {
		if t == title {
			n++
		}
	}
	return n
}

func (d *titleDeliverer) all() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.titles...)
}

// syncBuffer is a log sink safe to write from the daemon's goroutines while
// the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// healthRig is one running beacon over a runtime fake.
type healthRig struct {
	rt       *runtimetest.Runtime
	d        *titleDeliverer
	logs     *syncBuffer
	sentinel int
}

// startHealthRig runs beacon over rt with the default event set (beacon.on
// unset), no correlation window, and no restart-loop detection.
func startHealthRig(t *testing.T, rt *runtimetest.Runtime) *healthRig {
	t.Helper()
	d := &titleDeliverer{}
	sp, err := spool.New(t.TempDir(), 0, clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	engine := policy.New(d, sp, clock.Real{}, policy.Config{
		DedupWindow: time.Minute, MaxAttempts: 1, WatchDefault: "ops",
	}, nil)
	cfg := config.Config{
		Watch:    config.WatchConfig{Enabled: true, Runtime: "docker", DefaultChannel: "ops"},
		Spool:    config.SpoolConfig{Dir: t.TempDir(), RetryInterval: time.Minute},
		Dedup:    config.DedupConfig{Window: time.Minute},
		Delivery: config.DeliveryConfig{MaxAttempts: 1},
	}
	logs := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = Run(ctx, Deps{Config: cfg, Runtime: rt, Engine: engine, Clock: clock.Real{},
			Logger: slog.New(slog.NewTextHandler(logs, nil))})
	}()
	return &healthRig{rt: rt, d: d, logs: logs}
}

func webLabels() map[string]string {
	return map[string]string{"beacon.enable": "true", "beacon.channel": "ops"}
}

func (r *healthRig) emit(t runtime.EventType) {
	r.rt.Emit(runtime.Event{Type: t, ID: "c1", Name: "web", Labels: webLabels()})
}

// settle emits a die for a fresh sentinel container and waits for its page.
// The watch path handles events in order and runs each through the pipeline
// before the next, so once the sentinel is delivered every event emitted
// before it has been fully processed.
func (r *healthRig) settle(t *testing.T) {
	t.Helper()
	r.sentinel++
	name := fmt.Sprintf("sentinel-%d", r.sentinel)
	r.rt.Emit(runtime.Event{Type: runtime.EventDie, ID: name, Name: name, Labels: webLabels()})
	waitFor(t, name+" to be delivered", func() bool { return r.d.count("die: container "+name) == 1 })
}

// t0 is the fixtures' container start time.
var t0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// probe is one health log entry starting at t0 plus at.
func probe(at time.Duration, exit int) runtime.HealthProbe {
	return runtime.HealthProbe{Start: t0.Add(at), End: t0.Add(at + 100*time.Millisecond), ExitCode: exit}
}

const (
	probePass = 0
	probeFail = 1
)

// webContainer is the inspect result for c1, started at t0.
func webContainer(health string, log ...runtime.HealthProbe) runtime.Container {
	return runtime.Container{ID: "c1", Name: "web", State: "running", Health: health, StartedAt: t0, HealthLog: log}
}

// TestHealthyStartSendsNothing: a container that starts and passes its first
// probe sends no "recovered".
func TestHealthyStartSendsNothing(t *testing.T) {
	rt := runtimetest.New()
	rt.Containers = []runtime.Container{webContainer("healthy", probe(30*time.Second, probePass))}
	r := startHealthRig(t, rt)

	r.emit(runtime.EventHealthStatusHealthy)
	r.settle(t)

	if n := r.d.count(recoveredWeb); n != 0 {
		t.Fatalf("a start reaching healthy is not a recovery, delivered %v", r.d.all())
	}
}

// TestStartPeriodFailuresThenHealthySendsNothing: failing probes before the
// container first passes may fall in the healthcheck's start period, where
// Docker does not count them, so they send no "recovered".
func TestStartPeriodFailuresThenHealthySendsNothing(t *testing.T) {
	rt := runtimetest.New()
	rt.Containers = []runtime.Container{webContainer("healthy",
		probe(5*time.Second, probeFail), probe(10*time.Second, probeFail), probe(15*time.Second, probeFail),
		probe(20*time.Second, probeFail), probe(25*time.Second, probePass))}
	r := startHealthRig(t, rt)

	r.emit(runtime.EventHealthStatusHealthy)
	r.settle(t)

	if n := r.d.count(recoveredWeb); n != 0 {
		t.Fatalf("start-period failures then healthy is not a recovery, delivered %v", r.d.all())
	}
}

// TestSawUnhealthyThenHealthyRecovers: beacon saw the container go unhealthy,
// so the healthy transition after it is one "recovered". The log alone could
// not prove it (no pass before the failures), so this rests on what beacon saw.
func TestSawUnhealthyThenHealthyRecovers(t *testing.T) {
	rt := runtimetest.New()
	rt.Containers = []runtime.Container{webContainer("healthy",
		probe(5*time.Second, probeFail), probe(10*time.Second, probeFail), probe(15*time.Second, probeFail),
		probe(20*time.Second, probeFail), probe(25*time.Second, probePass))}
	r := startHealthRig(t, rt)

	r.emit(runtime.EventHealthStatusUnhealthy)
	waitFor(t, "the unhealthy page", func() bool { return r.d.count("unhealthy: container web") == 1 })
	r.emit(runtime.EventHealthStatusHealthy)
	r.settle(t)

	if n := r.d.count(recoveredWeb); n != 1 {
		t.Fatalf("unhealthy then healthy must send one recovered, got %d in %v", n, r.d.all())
	}
}

// TestHealthLogRecoveryWithoutSeeingUnhealthy: beacon never saw the unhealthy
// transition (it was down, say), but the log shows a pass, then three failures
// (Docker's default retries) that count because the container had already
// passed, then the pass the healthy transition came from. One "recovered".
func TestHealthLogRecoveryWithoutSeeingUnhealthy(t *testing.T) {
	rt := runtimetest.New()
	rt.Containers = []runtime.Container{webContainer("healthy",
		probe(30*time.Second, probePass), probe(60*time.Second, probeFail), probe(90*time.Second, probeFail),
		probe(120*time.Second, probeFail), probe(150*time.Second, probePass))}
	r := startHealthRig(t, rt)

	r.emit(runtime.EventHealthStatusHealthy)
	r.settle(t)

	if n := r.d.count(recoveredWeb); n != 1 {
		t.Fatalf("a logged unhealthy spell then a pass must send one recovered, got %d in %v", n, r.d.all())
	}
}

// TestDieThenFreshStartSendsNoRecovered: a die marks the container firing in
// beacon's state engine, but a die is not unhealthy, so the fresh start
// reaching healthy is not a health recovery. The log still holds the previous
// run's probes, a pass then failures, which sit before this run's start and so
// do not count either.
func TestDieThenFreshStartSendsNoRecovered(t *testing.T) {
	rt := runtimetest.New()
	c := webContainer("healthy",
		probe(-4*time.Minute, probePass), probe(-3*time.Minute, probeFail), probe(-2*time.Minute, probeFail),
		probe(-1*time.Minute, probeFail), probe(30*time.Second, probePass))
	c.ExitCode = 1
	rt.Containers = []runtime.Container{c}
	r := startHealthRig(t, rt)

	r.emit(runtime.EventDie)
	waitFor(t, "the die page", func() bool { return r.d.count("die: container web") == 1 })
	r.emit(runtime.EventStart)
	r.emit(runtime.EventHealthStatusHealthy)
	r.settle(t)

	if n := r.d.count(recoveredWeb); n != 0 {
		t.Fatalf("a die then a fresh start to healthy is not a health recovery, delivered %v", r.d.all())
	}
}

// TestHealthyInspectFailureSendsResolveAndWarns: with the inspect failing,
// beacon cannot read the health log, so it fails open. It sends the resolve as
// before and logs a WARN naming the container and the error.
func TestHealthyInspectFailureSendsResolveAndWarns(t *testing.T) {
	rt := runtimetest.New()
	rt.Containers = []runtime.Container{webContainer("healthy", probe(30*time.Second, probePass))}
	rt.Faults.Inspect = errors.New("inspect: daemon went away")
	r := startHealthRig(t, rt)

	r.emit(runtime.EventHealthStatusHealthy)
	r.settle(t)

	if n := r.d.count(recoveredWeb); n != 1 {
		t.Fatalf("an inspect failure must fail open and send the resolve, got %d in %v", n, r.d.all())
	}
	var warn string
	for _, line := range strings.Split(r.logs.String(), "\n") {
		if strings.Contains(line, "level=WARN") && strings.Contains(line, "container=web") &&
			strings.Contains(line, "inspect: daemon went away") {
			warn = line
		}
	}
	if warn == "" {
		t.Fatalf("an inspect failure on a healthy transition must log a WARN with the container and the error; log:\n%s", r.logs.String())
	}
}
