// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package watch

import (
	"bytes"
	"context"
	"log/slog"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/tagwright/beacon/internal/clock"
	"github.com/tagwright/beacon/internal/discovery"
	"github.com/tagwright/core/runtime"
	"github.com/tagwright/core/runtime/runtimetest"
)

func sourceWithLogs(rt runtime.Runtime) (*Source, *bytes.Buffer) {
	var logs bytes.Buffer
	s := New(rt, Config{DefaultChannel: "ops", RestartThreshold: 3, RestartWindow: time.Minute},
		clock.Real{}, slog.New(slog.NewTextHandler(&logs, nil)))
	return s, &logs
}

// TestUnknownLabelSuffixWarnsOncePerContainer is the runtime half of the
// label-typo guard. beacon.enabel is ignored, so the container is not opted in
// and no alert will ever fire. The log must say so, naming the container, the
// key and the value, once however many events the container produces.
func TestUnknownLabelSuffixWarnsOncePerContainer(t *testing.T) {
	rt := runtimetest.New()
	rt.Containers = []runtime.Container{{ID: "c1", Name: "web"}}
	s, logs := sourceWithLogs(rt)
	c := &collector{}
	labels := map[string]string{"beacon.enabel": "true", "beacon.channel": "ops"}

	for i := 0; i < 3; i++ {
		s.handle(context.Background(), runtime.Event{Type: runtime.EventDie, ID: "c1", Name: "web", Labels: labels}, c.emit)
	}
	if len(c.alerts) != 0 {
		t.Fatalf("the typo leaves the container opted out, got %d alerts", len(c.alerts))
	}
	out := logs.String()
	if n := strings.Count(out, "level=WARN"); n != 1 {
		t.Fatalf("want exactly one warning for three events, got %d; log:\n%s", n, out)
	}
	for _, want := range []string{"container=web", "beacon.enabel", "true", "unknown"} {
		if !strings.Contains(out, want) {
			t.Errorf("warning lacks %q; log:\n%s", want, out)
		}
	}

	// A different container with the same typo warns for itself.
	s.handle(context.Background(), runtime.Event{Type: runtime.EventDie, ID: "c2", Name: "api", Labels: labels}, c.emit)
	if n := strings.Count(logs.String(), "level=WARN"); n != 2 {
		t.Fatalf("a second container must get its own warning, got %d total", n)
	}
}

func TestUnknownEventNameWarns(t *testing.T) {
	rt := runtimetest.New()
	rt.Containers = []runtime.Container{{ID: "c1", Name: "web"}}
	s, logs := sourceWithLogs(rt)
	c := &collector{}
	labels := map[string]string{"beacon.enable": "true", "beacon.on": "die,dye"}

	s.handle(context.Background(), runtime.Event{Type: runtime.EventDie, ID: "c1", Name: "web", Labels: labels}, c.emit)
	out := logs.String()
	for _, want := range []string{"level=WARN", "container=web", "beacon.on", "dye"} {
		if !strings.Contains(out, want) {
			t.Errorf("warning lacks %q; log:\n%s", want, out)
		}
	}
	if len(c.alerts) != 1 {
		t.Errorf("the valid event in the same label still raises, got %d alerts", len(c.alerts))
	}
}

func TestValidLabelsDoNotWarn(t *testing.T) {
	rt := runtimetest.New()
	rt.Containers = []runtime.Container{{ID: "c1", Name: "web"}}
	s, logs := sourceWithLogs(rt)
	labels := map[string]string{"beacon.enable": "true", "beacon.on": "die,oom", "beacon.name": "W"}
	s.handle(context.Background(), runtime.Event{Type: runtime.EventDie, ID: "c1", Name: "web", Labels: labels}, (&collector{}).emit)
	if strings.Contains(logs.String(), "WARN") {
		t.Fatalf("valid labels warned:\n%s", logs.String())
	}
}

// trigger is the runtime event that makes the watch path raise each beacon
// event kind. restart is raised from a start event, over Inspect.
var triggers = map[string]runtime.EventType{
	"die":           runtime.EventDie,
	"oom":           runtime.EventOOM,
	"health_status": runtime.EventHealthStatusUnhealthy,
	"restart":       runtime.EventStart,
}

// raised reports whether the watch path raises an alert for the event when the
// container's labels are the given ones.
func raised(t *testing.T, event string, labels map[string]string) bool {
	t.Helper()
	rt := runtimetest.New()
	rt.Containers = []runtime.Container{{ID: "c1", Name: "web", RestartCount: 5}}
	clk := runtimetest.NewClock(time.Unix(1_000_000, 0), 0)
	s := newSourceWith(rt, clk)
	c := &collector{}
	ev := runtime.Event{Type: triggers[event], ID: "c1", Name: "web", Labels: labels}
	for i := 0; i < 3; i++ { // enough starts to cross the restart threshold
		s.handle(context.Background(), ev, c.emit)
	}
	for _, a := range c.alerts {
		if a.Event == event {
			return true
		}
	}
	return false
}

// unconsultedEvents returns the accepted event names for which naming the
// event in beacon.on does not raise it, or excluding it does not silence it.
func unconsultedEvents(events []string, check func(event string, labels map[string]string) bool) []string {
	var out []string
	for _, e := range events {
		on := map[string]string{"beacon.enable": "true", "beacon.on": e}
		off := map[string]string{"beacon.enable": "true", "beacon.exclude": e}
		if !check(e, on) || check(e, off) {
			out = append(out, e)
		}
	}
	return out
}

func TestEveryAcceptedEventIsConsulted(t *testing.T) {
	var have []string
	for e := range triggers {
		have = append(have, e)
	}
	sort.Strings(have)
	want := append([]string(nil), discovery.KnownEvents...)
	sort.Strings(want)
	if !reflect.DeepEqual(have, want) {
		t.Fatalf("trigger table %v and discovery.KnownEvents %v differ, add the new event's trigger", have, want)
	}
	check := func(e string, l map[string]string) bool { return raised(t, e, l) }
	if got := unconsultedEvents(discovery.KnownEvents, check); len(got) != 0 {
		t.Fatalf("accepted events the watch path never raises or never excludes: %v", got)
	}
}

// TestUnconsultedEventGuardGoesRed is the committed negative fixture: an
// event the grammar accepts but the watch path never acts on is caught.
func TestUnconsultedEventGuardGoesRed(t *testing.T) {
	planted := append(append([]string(nil), discovery.KnownEvents...), "planted")
	check := func(e string, l map[string]string) bool {
		if e == "planted" {
			return false // nothing raises it
		}
		return raised(t, e, l)
	}
	got := unconsultedEvents(planted, check)
	if !reflect.DeepEqual(got, []string{"planted"}) {
		t.Fatalf("guard on a planted unconsulted event = %v, want [planted]", got)
	}
}
