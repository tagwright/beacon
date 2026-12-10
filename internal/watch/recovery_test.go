// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package watch

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/tagwright/beacon/internal/alert"
	"github.com/tagwright/beacon/internal/clock"
	"github.com/tagwright/core/runtime"
	"github.com/tagwright/core/runtime/runtimetest"
)

var started = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// at is a probe starting at the container start plus d.
func at(d time.Duration, exit int) runtime.HealthProbe {
	return runtime.HealthProbe{Start: started.Add(d), End: started.Add(d + 100*time.Millisecond), ExitCode: exit}
}

// TestHealthLogShowsRecovery pins the log rule, its run boundary included.
func TestHealthLogShowsRecovery(t *testing.T) {
	s := time.Second
	cases := []struct {
		name      string
		startedAt time.Time
		log       []runtime.HealthProbe
		want      bool
	}{
		{"no log", started, nil, false},
		{"first probe passes", started, []runtime.HealthProbe{at(30*s, 0)}, false},
		{"passes only", started, []runtime.HealthProbe{at(30*s, 0), at(60*s, 0)}, false},
		{"failures before the first pass may be the start period", started,
			[]runtime.HealthProbe{at(5*s, 1), at(10*s, 1), at(15*s, 1), at(20*s, 1), at(25*s, 0)}, false},
		{"pass, retries failures, pass", started,
			[]runtime.HealthProbe{at(30*s, 0), at(60*s, 1), at(90*s, 1), at(120*s, 1), at(150*s, 0)}, true},
		{"one failure after a pass is enough with retries unknown", started,
			[]runtime.HealthProbe{at(30*s, 0), at(60*s, 1), at(90*s, 0)}, true},
		{"a timed-out probe is a failure", started,
			[]runtime.HealthProbe{at(30*s, 0), at(60*s, -1), at(90*s, 0)}, true},
		{"failing again after the latest pass", started,
			[]runtime.HealthProbe{at(30*s, 0), at(60*s, 1), at(90*s, 0), at(120*s, 1)}, true},
		{"no pass after the failures", started,
			[]runtime.HealthProbe{at(30*s, 0), at(60*s, 1), at(90*s, 1)}, false},
		{"latest pass follows a pass, older failures do not count", started,
			[]runtime.HealthProbe{at(30*s, 0), at(60*s, 1), at(90*s, 0), at(120*s, 0)}, false},
		{"previous run's pass and failures do not count", started,
			[]runtime.HealthProbe{at(-4*time.Minute, 0), at(-3*time.Minute, 1), at(-2*time.Minute, 1), at(-1*time.Minute, 1), at(30*s, 0)}, false},
		{"previous run's pass does not open this run", started,
			[]runtime.HealthProbe{at(-1*time.Minute, 0), at(10*s, 1), at(20*s, 1), at(30*s, 0)}, false},
		{"a pass exactly at the start is in this run", started,
			[]runtime.HealthProbe{at(0, 0), at(10*s, 1), at(20*s, 0)}, true},
		{"a pass a nanosecond before the start is not", started,
			[]runtime.HealthProbe{at(-time.Nanosecond, 0), at(10*s, 1), at(20*s, 0)}, false},
		{"zero start time reads the whole log", time.Time{},
			[]runtime.HealthProbe{at(-1*time.Minute, 0), at(10*s, 1), at(20*s, 0)}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := runtime.Container{StartedAt: tc.startedAt, HealthLog: tc.log}
			if got := healthLogShowsRecovery(c); got != tc.want {
				t.Fatalf("healthLogShowsRecovery = %v, want %v", got, tc.want)
			}
		})
	}
}

// firingSpy is a Config.Firing stand-in that records what it was asked.
type firingSpy struct {
	answer bool
	asked  []alert.Alert
}

func (f *firingSpy) firing(a alert.Alert) bool {
	f.asked = append(f.asked, a)
	return f.answer
}

func healthSource(rt runtime.Runtime, spy *firingSpy, logs *bytes.Buffer) *Source {
	cfg := Config{DefaultChannel: "ops"}
	if spy != nil {
		cfg.Firing = spy.firing
	}
	return New(rt, cfg, clock.Real{}, slog.New(slog.NewTextHandler(logs, nil)))
}

func healthyEvent() runtime.Event {
	return runtime.Event{Type: runtime.EventHealthStatusHealthy, ID: "c1", Name: "web", Labels: beaconLabels()}
}

// TestHealthyTransitionMarksNotRecovery drives the watch path's decision on a
// healthy transition, one evidence source at a time.
func TestHealthyTransitionMarksNotRecovery(t *testing.T) {
	startOnly := runtime.Container{ID: "c1", Name: "web", Health: "healthy", StartedAt: started,
		HealthLog: []runtime.HealthProbe{at(30*time.Second, 0)}}
	loggedSpell := runtime.Container{ID: "c1", Name: "web", Health: "healthy", StartedAt: started,
		HealthLog: []runtime.HealthProbe{at(30*time.Second, 0), at(60*time.Second, 1), at(90*time.Second, 0)}}
	inspectDown := errors.New("inspect: daemon went away")

	cases := []struct {
		name            string
		c               runtime.Container
		inspectFault    error
		spy             *firingSpy
		wantNotRecovery bool
		wantWarn        bool
	}{
		{"start, no record, no state engine", startOnly, nil, nil, true, false},
		{"start, state engine saw nothing", startOnly, nil, &firingSpy{answer: false}, true, false},
		{"state engine saw it unhealthy", startOnly, nil, &firingSpy{answer: true}, false, false},
		{"log shows the unhealthy spell", loggedSpell, nil, &firingSpy{answer: false}, false, false},
		{"inspect failed, fails open with a warning", startOnly, inspectDown, &firingSpy{answer: false}, false, true},
		{"inspect failed but the state engine decides", startOnly, inspectDown, &firingSpy{answer: true}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := runtimetest.New()
			rt.Containers = []runtime.Container{tc.c}
			rt.Faults.Inspect = tc.inspectFault
			var logs bytes.Buffer
			s := healthSource(rt, tc.spy, &logs)
			col := &collector{}

			s.handle(context.Background(), healthyEvent(), col.emit)

			if len(col.alerts) != 1 {
				t.Fatalf("a healthy transition raises one resolve, got %d", len(col.alerts))
			}
			a := col.alerts[0]
			if a.State != alert.StateResolved {
				t.Fatalf("state = %q, want resolved", a.State)
			}
			if a.NotRecovery != tc.wantNotRecovery {
				t.Fatalf("NotRecovery = %v, want %v", a.NotRecovery, tc.wantNotRecovery)
			}
			if tc.spy != nil {
				if len(tc.spy.asked) != 1 {
					t.Fatalf("the state engine should be asked once, asked %d", len(tc.spy.asked))
				}
				q := tc.spy.asked[0]
				if q.Event != "health_status" || q.Container != "web" || q.State != alert.StateResolved {
					t.Fatalf("the state engine was asked about %q/%q/%q, want health_status/web/resolved", q.Event, q.Container, q.State)
				}
			}
			warned := strings.Contains(logs.String(), "level=WARN") &&
				strings.Contains(logs.String(), "container=web") &&
				strings.Contains(logs.String(), "inspect: daemon went away")
			if warned != tc.wantWarn {
				t.Fatalf("warned = %v, want %v; log:\n%s", warned, tc.wantWarn, logs.String())
			}
		})
	}
}

// TestUnhealthyTransitionIsNeverMarked proves only a resolve carries the mark,
// and that a firing alert does not consult the state engine.
func TestUnhealthyTransitionIsNeverMarked(t *testing.T) {
	rt := runtimetest.New()
	rt.Containers = []runtime.Container{{ID: "c1", Name: "web", Health: "unhealthy", StartedAt: started}}
	spy := &firingSpy{}
	var logs bytes.Buffer
	s := healthSource(rt, spy, &logs)
	col := &collector{}

	s.handle(context.Background(), runtime.Event{Type: runtime.EventHealthStatusUnhealthy, ID: "c1", Name: "web", Labels: beaconLabels()}, col.emit)

	if len(col.alerts) != 1 || col.alerts[0].NotRecovery {
		t.Fatalf("an unhealthy transition fires unmarked, got %+v", col.alerts)
	}
	if len(spy.asked) != 0 {
		t.Fatalf("a firing alert must not consult the state engine, asked %d", len(spy.asked))
	}
}
