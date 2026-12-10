// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

// Package watch is beacon's container-runtime ingress path. It watches the
// runtime through core and, for any container carrying beacon's opt-in labels,
// raises an alert from lifecycle and health events: exit or die, OOM-kill, a
// healthcheck transition, and a restart loop. Discovery is by label, on any
// container on the host, whether or not it is a tagwright tool. beacon watches
// through core's socket handling rather than reimplementing it, and it never
// reaches past core to the Docker SDK.
//
// core v0.6.0 surfaces the die, oom, and health_status events directly and
// exposes ExitCode, OOMKilled, and RestartCount on Inspect. Restart-loop
// detection is beacon's own policy over RestartCount and start cadence: core
// reports the raw count, beacon decides what a loop is.
package watch

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/tagwright/beacon/internal/alert"
	"github.com/tagwright/beacon/internal/clock"
	"github.com/tagwright/beacon/internal/discovery"
	"github.com/tagwright/courier"
	"github.com/tagwright/core/runtime"
)

// Watch reconnect defaults. core's Watch is a one-shot stream that closes when
// the underlying Docker event stream ends (a daemon restart, a socket blip, or
// the SDK stream cycling). beacon is a long-lived notifier: it must
// re-subscribe rather than exit, matching the suite convention aboard and berm
// established. A genuinely fatal condition is logged loudly (the charter's
// fail-loud posture) and retried, never a silent process exit.
const (
	defaultReconnectMin = 1 * time.Second
	defaultReconnectMax = 30 * time.Second
	// healthyRun is how long a subscription must last to be considered
	// healthy, resetting the backoff. A stream that ends almost immediately
	// (the failure mode this fixes) does not reset it, so repeated instant
	// closes back off instead of hot-looping.
	healthyRun = 30 * time.Second
)

// Config configures the watch source.
type Config struct {
	// DefaultChannel covers an opted-in container that names no channel.
	DefaultChannel string
	// RestartThreshold and RestartWindow tune restart-loop detection. A
	// threshold of zero disables it.
	RestartThreshold int
	RestartWindow    time.Duration
	// ReconnectMin and ReconnectMax bound the reconnect backoff between
	// watch subscriptions. Zero uses the defaults.
	ReconnectMin time.Duration
	ReconnectMax time.Duration
	// Firing reports whether beacon's state engine holds the alert's event as
	// firing for the alert's incident. The watch path asks it, with a
	// health_status resolve, whether beacon saw the container go unhealthy.
	// Nil means beacon keeps no such record, and the health log decides.
	Firing func(alert.Alert) bool
}

// Source is the watch ingress path. It reads core's event stream, parses each
// container's beacon labels, enriches an alert from Inspect, and emits it into
// the governed pipeline.
type Source struct {
	rt             runtime.Runtime
	defaultChannel string
	restart        *restartDetector
	firing         func(alert.Alert) bool
	clock          clock.Clock
	reconnectMin   time.Duration
	reconnectMax   time.Duration
	logger         *slog.Logger

	warnedMu sync.Mutex
	warned   map[string]struct{}
}

// New constructs a watch Source over a core runtime.
func New(rt runtime.Runtime, cfg Config, clk clock.Clock, logger *slog.Logger) *Source {
	if logger == nil {
		logger = slog.Default()
	}
	if clk == nil {
		clk = clock.Real{}
	}
	min, max := cfg.ReconnectMin, cfg.ReconnectMax
	if min <= 0 {
		min = defaultReconnectMin
	}
	if max <= 0 {
		max = defaultReconnectMax
	}
	return &Source{
		rt:             rt,
		defaultChannel: cfg.DefaultChannel,
		restart:        newRestartDetector(clk, cfg.RestartThreshold, cfg.RestartWindow),
		firing:         cfg.Firing,
		clock:          clk,
		reconnectMin:   min,
		reconnectMax:   max,
		logger:         logger,
		warned:         make(map[string]struct{}),
	}
}

// Run watches the runtime until ctx is cancelled, re-subscribing when a stream
// ends so a socket blip or a stream cycling never stops the notifier. It
// returns nil only on ctx cancellation; a recoverable stream end is logged and
// retried with capped backoff rather than surfaced as a fatal error, so the
// process does not exit while there is any chance of reconnecting.
func (s *Source) Run(ctx context.Context, emit func(context.Context, alert.Alert) error) error {
	backoff := s.reconnectMin
	for {
		if ctx.Err() != nil {
			return nil
		}
		start := s.clock.Now()
		s.watchOnce(ctx, emit)
		if ctx.Err() != nil {
			return nil
		}
		// A subscription that lasted a healthy while resets the backoff, so
		// only repeated instant closes escalate.
		if s.clock.Now().Sub(start) >= healthyRun {
			backoff = s.reconnectMin
		}
		s.logger.Warn("beacon: watch stream ended, reconnecting", "backoff", backoff)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > s.reconnectMax {
			backoff = s.reconnectMax
		}
	}
}

// watchOnce consumes a single watch subscription until its stream ends or ctx
// is cancelled. A stream error is logged loudly, never returned as fatal; the
// caller reconnects.
func (s *Source) watchOnce(ctx context.Context, emit func(context.Context, alert.Alert) error) {
	events, errs := s.rt.Watch(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case err, ok := <-errs:
			if !ok {
				return
			}
			if err != nil {
				s.logger.Error("beacon: watch stream error", "error", err)
			}
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			s.handle(ctx, ev, emit)
		}
	}
}

// handle processes one event: a start feeds restart-loop detection, a
// die/oom/health event raises an alert directly.
func (s *Source) handle(ctx context.Context, ev runtime.Event, emit func(context.Context, alert.Alert) error) {
	s.warnLabelProblems(ev)
	spec, err := discovery.Parse(ev.Labels)
	if err != nil {
		s.logger.Warn("beacon: label parse failed", "container", ev.Name, "error", err)
		return
	}
	if !spec.Enabled {
		return
	}

	if ev.Type == runtime.EventStart {
		s.checkRestartLoop(ctx, ev, spec, emit)
		return
	}

	kind, known := beaconKind(ev.Type)
	if !known || !spec.Wants(kind) {
		return
	}
	a := s.buildAlert(ctx, ev, kind, spec)
	if emitErr := emit(ctx, a); emitErr != nil {
		s.logger.Warn("beacon: watch emit failed", "container", ev.Name, "error", emitErr)
	}
}

// warnLabelProblems logs each unknown beacon label suffix and unknown event
// name on a container, once per container. Parse ignores them, so a typo such
// as beacon.enabel silently opts the container out, and this is the only trace.
func (s *Source) warnLabelProblems(ev runtime.Event) {
	for _, p := range discovery.Problems(ev.Labels) {
		id := ev.ID
		if id == "" {
			id = ev.Name
		}
		k := id + "\x00" + p.Kind + "\x00" + p.Key + "\x00" + p.Value
		s.warnedMu.Lock()
		_, seen := s.warned[k]
		s.warned[k] = struct{}{}
		s.warnedMu.Unlock()
		if seen {
			continue
		}
		if p.Kind == discovery.ProblemUnknownEvent {
			s.logger.Warn("beacon: unknown event name in label, ignored",
				"container", ev.Name, "key", p.Key, "value", p.Value, "known", discovery.KnownEvents)
		} else {
			s.logger.Warn("beacon: unknown label suffix, ignored",
				"container", ev.Name, "key", p.Key, "value", p.Value, "known", discovery.Suffixes)
		}
	}
}

// checkRestartLoop consults the detector on a container start and raises a
// restart-loop alert when the cadence crosses the threshold.
func (s *Source) checkRestartLoop(ctx context.Context, ev runtime.Event, spec discovery.Spec, emit func(context.Context, alert.Alert) error) {
	if !spec.Wants("restart") {
		return
	}
	c, err := s.rt.Inspect(ctx, ev.ID)
	if err != nil {
		s.logger.Warn("beacon: restart-loop check skipped, inspect failed", "container", ev.Name, "error", err)
		return
	}
	if !s.restart.observe(ev.ID, c.RestartCount) {
		return
	}
	name := containerName(spec, ev)
	channel := s.channelFor(spec)
	a := alert.Alert{
		Channel:     channel,
		DedupKey:    ev.ID + "|restart",
		Source:      alert.SourceWatch,
		Container:   ev.Name,
		Event:       "restart",
		Labels:      spec.Labels,
		Severity:    spec.Severity,
		State:       alert.StateFiring,
		MinInterval: spec.MinInterval,
		Notification: courier.Notification{
			Title: fmt.Sprintf("restart loop: container %s", name),
			Body:  fmt.Sprintf("container %s has restarted %d times", name, c.RestartCount),
			Level: courier.LevelError,
			Fields: map[string]string{
				"container":     name,
				"event":         "restart",
				"id":            ev.ID,
				"restart_count": strconv.Itoa(c.RestartCount),
			},
		},
	}
	if emitErr := emit(ctx, a); emitErr != nil {
		s.logger.Warn("beacon: restart alert emit failed", "container", ev.Name, "error", emitErr)
	}
}

// buildAlert turns a die/oom/health event into a native alert, enriching the
// content from Inspect on a best-effort basis (a container that is already gone
// still raises an alert from what the event carries).
func (s *Source) buildAlert(ctx context.Context, ev runtime.Event, kind string, spec discovery.Spec) alert.Alert {
	name := containerName(spec, ev)
	recovered := ev.Type == runtime.EventHealthStatusHealthy
	level := courier.LevelError
	if recovered {
		level = courier.LevelInfo
	}

	fields := map[string]string{
		"container": name,
		"event":     kind,
		"id":        ev.ID,
	}
	title := fmt.Sprintf("%s: container %s", kind, name)
	switch {
	case kind == "health_status" && recovered:
		title = fmt.Sprintf("recovered: container %s healthy", name)
	case kind == "health_status":
		title = fmt.Sprintf("unhealthy: container %s", name)
	}

	c, inspectErr := s.rt.Inspect(ctx, ev.ID)
	if inspectErr == nil {
		if kind == "die" {
			fields["exit_code"] = strconv.Itoa(c.ExitCode)
			if c.OOMKilled {
				fields["oom_killed"] = "true"
			}
		}
		if kind == "oom" || c.OOMKilled {
			fields["oom_killed"] = "true"
		}
		if c.Health != "" {
			fields["health"] = c.Health
		}
	}

	// beacon owns the firing-to-resolved state: a health recovery is a resolve,
	// everything else on the watch path is a firing point event. The state
	// engine reads this before the router so a state: rule can match.
	state := alert.StateFiring
	if kind == "health_status" && recovered {
		state = alert.StateResolved
	}

	a := alert.Alert{
		Channel:      s.channelFor(spec),
		DedupKey:     ev.ID + "|" + kind,
		Source:       alert.SourceWatch,
		Container:    ev.Name,
		Event:        kind,
		Labels:       spec.Labels,
		Severity:     spec.Severity,
		State:        state,
		MinInterval:  spec.MinInterval,
		Notification: courier.Notification{Title: title, Level: level, Fields: fields},
	}
	if state == alert.StateResolved {
		a.NotRecovery = !s.healthRecovery(a, c, inspectErr)
	}
	return a
}

// healthRecovery decides whether a healthy transition is a recovery. The
// engine sends health_status: healthy on every change into healthy, and a
// container start reaching healthy is one, so the transition alone proves
// nothing. It is a recovery when beacon's state engine saw this container go
// unhealthy (a die or a restart loop marks a container firing too, so the
// check is on the health_status kind), or when the health log shows it. When
// the inspect failed there is no log to read, so it fails open: a missed
// recovery is worse than one false "recovered".
func (s *Source) healthRecovery(a alert.Alert, c runtime.Container, inspectErr error) bool {
	if s.firing != nil && s.firing(a) {
		return true
	}
	if inspectErr != nil {
		s.logger.Warn("beacon: health recovery check failed, inspect failed, sending the resolve",
			"container", a.Container, "error", inspectErr)
		return true
	}
	return healthLogShowsRecovery(c)
}

// healthLogShowsRecovery reports whether the container's health log shows it
// was unhealthy before its latest passing probe.
//
// Only the current run counts: a probe that started before the container's
// StartedAt belongs to an earlier run (the engine keeps the log across a
// restart), so a die and a fresh start never read as a recovery. A zero
// StartedAt gives no boundary, and the whole log is read.
//
// Docker ignores a failing probe inside the healthcheck's start period only
// while the container has not yet passed. core does not report the start
// period or the retries, so a failure counts only when a passing probe earlier
// in the same run precedes it, which Docker counts whatever the start period.
// So the latest pass must follow one or more failures, and those failures must
// follow an earlier pass in this run. The engine sends a healthy transition only
// when the status changes, and after a pass the status is healthy or
// unhealthy, so a healthy transition on that latest pass means the failures
// reached the retries and the container was unhealthy.
func healthLogShowsRecovery(c runtime.Container) bool {
	run := make([]runtime.HealthProbe, 0, len(c.HealthLog))
	for _, p := range c.HealthLog {
		if c.StartedAt.IsZero() || !p.Start.Before(c.StartedAt) {
			run = append(run, p)
		}
	}
	last := len(run) - 1
	for last >= 0 && run[last].ExitCode != 0 {
		last--
	}
	if last < 0 {
		return false
	}
	i := last - 1
	failures := 0
	for i >= 0 && run[i].ExitCode != 0 {
		failures++
		i--
	}
	return failures >= 1 && i >= 0
}

func (s *Source) channelFor(spec discovery.Spec) string {
	if spec.Channel != "" {
		return spec.Channel
	}
	return s.defaultChannel
}

func containerName(spec discovery.Spec, ev runtime.Event) string {
	if spec.Name != "" {
		return spec.Name
	}
	return ev.Name
}

// beaconKind maps a core EventType to beacon's event-kind vocabulary. Health
// transitions (healthy and unhealthy) both map to the health_status kind; the
// direction becomes the alert level.
func beaconKind(t runtime.EventType) (string, bool) {
	switch t {
	case runtime.EventDie:
		return "die", true
	case runtime.EventOOM:
		return "oom", true
	case runtime.EventHealthStatusHealthy, runtime.EventHealthStatusUnhealthy:
		return "health_status", true
	default:
		return "", false
	}
}
