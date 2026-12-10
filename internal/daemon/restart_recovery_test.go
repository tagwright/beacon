// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package daemon

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/tagwright/beacon/internal/clock"
	"github.com/tagwright/beacon/internal/config"
	"github.com/tagwright/beacon/internal/history"
	"github.com/tagwright/beacon/internal/policy"
	"github.com/tagwright/beacon/internal/spool"
	"github.com/tagwright/core/runtime"
	"github.com/tagwright/core/runtime/runtimetest"
)

// These tests restart beacon itself. Each beacon is a fresh Run over a fresh
// pipeline, so what the first one saw lives only in the history store the two
// share. A DOWN the operator was paged about must still get its "recovered"
// from the next beacon, and a container start must still send nothing.

// startHistoryRig runs one beacon over rt whose pipeline records to the history
// store in dir. stop cancels it and waits for Run to return, so the next beacon
// over the same dir starts only after this one has stopped.
func startHistoryRig(t *testing.T, rt *runtimetest.Runtime, dir string) (*healthRig, func()) {
	t.Helper()
	d := &titleDeliverer{}
	sp, err := spool.New(t.TempDir(), 0, clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	hist, err := history.New(dir, 0, 0, clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	engine := policy.New(d, sp, clock.Real{}, policy.Config{
		DedupWindow: time.Minute, MaxAttempts: 1, WatchDefault: "ops", History: hist,
	}, nil)
	cfg := config.Config{
		Watch:    config.WatchConfig{Enabled: true, Runtime: "docker", DefaultChannel: "ops"},
		Spool:    config.SpoolConfig{Dir: t.TempDir(), RetryInterval: time.Minute},
		Dedup:    config.DedupConfig{Window: time.Minute},
		Delivery: config.DeliveryConfig{MaxAttempts: 1},
	}
	logs := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = Run(ctx, Deps{Config: cfg, Runtime: rt, Engine: engine, Clock: clock.Real{},
			Logger: slog.New(slog.NewTextHandler(logs, nil))})
	}()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("beacon did not stop")
		}
	}
	t.Cleanup(stop)
	return &healthRig{rt: rt, d: d, logs: logs}, stop
}

// unhealthySpellLog is the health log after a container that had been
// healthy since t0 failed six probes in a row and then passed. Docker keeps the
// last five probes, so the pass before the spell has left the log, and the log
// reads the same as start-period failures. Only what beacon recorded can tell
// them apart.
func unhealthySpellLog() runtime.Container {
	return webContainer("healthy",
		probe(5*time.Minute, probeFail), probe(5*time.Minute+30*time.Second, probeFail),
		probe(6*time.Minute, probeFail), probe(6*time.Minute+30*time.Second, probeFail),
		probe(7*time.Minute, probePass))
}

// TestRecoveryAfterBeaconRestartNotifies: beacon pages DOWN, beacon restarts
// and loses its in-memory state, then the container recovers after a spell
// long enough to push the earlier pass out of the health log. The history
// still holds the unhealthy with no resolve after it, so the new beacon sends
// exactly one "recovered".
func TestRecoveryAfterBeaconRestartNotifies(t *testing.T) {
	dir := t.TempDir()

	rt1 := runtimetest.New()
	rt1.Containers = []runtime.Container{webContainer("unhealthy",
		probe(30*time.Second, probePass), probe(5*time.Minute, probeFail),
		probe(5*time.Minute+30*time.Second, probeFail), probe(6*time.Minute, probeFail))}
	first, stop := startHistoryRig(t, rt1, dir)
	first.emit(runtime.EventHealthStatusUnhealthy)
	waitFor(t, "the DOWN page", func() bool { return first.d.count("unhealthy: container web") == 1 })
	stop()

	rt2 := runtimetest.New()
	rt2.Containers = []runtime.Container{unhealthySpellLog()}
	second, _ := startHistoryRig(t, rt2, dir)
	second.emit(runtime.EventHealthStatusHealthy)
	second.settle(t)

	if n := second.d.count(recoveredWeb); n != 1 {
		t.Fatalf("a DOWN paged before beacon restarted must get one recovered, got %d in %v", n, second.d.all())
	}
}

// TestRecoveryAfterBeaconRestartPastDroppedResolve: the container's start
// reached healthy, which was not a recovery, so beacon dropped it but still
// recorded the resolve. Later it went unhealthy and beacon paged DOWN. That
// older resolve must not hide the later unhealthy from the next beacon.
func TestRecoveryAfterBeaconRestartPastDroppedResolve(t *testing.T) {
	dir := t.TempDir()

	rt1 := runtimetest.New()
	rt1.Containers = []runtime.Container{webContainer("healthy", probe(30*time.Second, probePass))}
	first, stop := startHistoryRig(t, rt1, dir)
	first.emit(runtime.EventHealthStatusHealthy)
	first.settle(t)
	if n := first.d.count(recoveredWeb); n != 0 {
		t.Fatalf("the start must not page, delivered %v", first.d.all())
	}
	first.emit(runtime.EventHealthStatusUnhealthy)
	waitFor(t, "the DOWN page", func() bool { return first.d.count("unhealthy: container web") == 1 })
	stop()

	rt2 := runtimetest.New()
	rt2.Containers = []runtime.Container{unhealthySpellLog()}
	second, _ := startHistoryRig(t, rt2, dir)
	second.emit(runtime.EventHealthStatusHealthy)
	second.settle(t)

	if n := second.d.count(recoveredWeb); n != 1 {
		t.Fatalf("an unhealthy after a dropped start resolve must still get one recovered, got %d in %v", n, second.d.all())
	}
}

// TestRestartedBeaconStartWithResolvedHistorySendsNothing: the history holds
// an unhealthy and the recovery that resolved it. After beacon restarts, a
// container start reaching healthy is still not a recovery.
func TestRestartedBeaconStartWithResolvedHistorySendsNothing(t *testing.T) {
	dir := t.TempDir()

	rt1 := runtimetest.New()
	rt1.Containers = []runtime.Container{webContainer("healthy",
		probe(30*time.Second, probePass), probe(60*time.Second, probeFail), probe(90*time.Second, probeFail),
		probe(120*time.Second, probeFail), probe(150*time.Second, probePass))}
	first, stop := startHistoryRig(t, rt1, dir)
	first.emit(runtime.EventHealthStatusUnhealthy)
	waitFor(t, "the DOWN page", func() bool { return first.d.count("unhealthy: container web") == 1 })
	first.emit(runtime.EventHealthStatusHealthy)
	waitFor(t, "the recovered page", func() bool { return first.d.count(recoveredWeb) == 1 })
	stop()

	rt2 := runtimetest.New()
	rt2.Containers = []runtime.Container{webContainer("healthy", probe(30*time.Second, probePass))}
	second, _ := startHistoryRig(t, rt2, dir)
	second.emit(runtime.EventStart)
	second.emit(runtime.EventHealthStatusHealthy)
	second.settle(t)

	if n := second.d.count(recoveredWeb); n != 0 {
		t.Fatalf("a start reaching healthy is not a recovery, even with a resolved unhealthy in the history, delivered %v", second.d.all())
	}
}

// TestRestartedBeaconDieThenStartSendsNothing: beacon paged a die, then
// restarted. The fresh container start reaching healthy is not a health
// recovery, since a die is not unhealthy, though the history holds a firing
// for this container with no resolve after it.
func TestRestartedBeaconDieThenStartSendsNothing(t *testing.T) {
	dir := t.TempDir()

	rt1 := runtimetest.New()
	dead := webContainer("unhealthy",
		probe(-4*time.Minute, probePass), probe(-3*time.Minute, probeFail), probe(-2*time.Minute, probeFail),
		probe(-1*time.Minute, probeFail))
	dead.ExitCode = 1
	rt1.Containers = []runtime.Container{dead}
	first, stop := startHistoryRig(t, rt1, dir)
	first.emit(runtime.EventDie)
	waitFor(t, "the die page", func() bool { return first.d.count("die: container web") == 1 })
	stop()

	rt2 := runtimetest.New()
	rt2.Containers = []runtime.Container{webContainer("healthy",
		probe(-4*time.Minute, probePass), probe(-3*time.Minute, probeFail), probe(-2*time.Minute, probeFail),
		probe(-1*time.Minute, probeFail), probe(30*time.Second, probePass))}
	second, _ := startHistoryRig(t, rt2, dir)
	second.emit(runtime.EventStart)
	second.emit(runtime.EventHealthStatusHealthy)
	second.settle(t)

	if n := second.d.count(recoveredWeb); n != 0 {
		t.Fatalf("a die then a fresh start to healthy is not a health recovery, delivered %v", second.d.all())
	}
}
