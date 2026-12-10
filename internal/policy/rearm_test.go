// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package policy

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tagwright/beacon/internal/alert"
	"github.com/tagwright/beacon/internal/ingest"
	"github.com/tagwright/core/runtime/runtimetest"
)

// A delivered resolve ends the incident, so the next firing for the same key is
// a new incident and must page, even inside the dedup and correlation windows.
// Repeats with no resolve between them are still one incident and still dedup.

// gatusEvent builds the alert the real gatus adapter produces for one endpoint
// and status, landed on the "ops" channel as the ingest handler would.
func gatusEvent(t *testing.T, endpoint, status string) alert.Alert {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"endpoint":    endpoint,
		"group":       "apps",
		"status":      status,
		"description": "probe " + status,
	})
	alerts, err := ingest.GatusAdapter{}.Adapt(body, nil)
	if err != nil || len(alerts) != 1 {
		t.Fatalf("gatus adapter: %v, %d alerts", err, len(alerts))
	}
	a := alerts[0]
	a.Channel = "ops"
	return a
}

func titles(d *capturingDeliverer) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, len(d.sent))
	for i, s := range d.sent {
		out[i] = s.notif.Title
	}
	return out
}

// TestDownAfterRecoveredDelivers proves DOWN, RECOVERED, DOWN for one endpoint
// inside the default 5m dedup and correlation windows delivers all three, and
// that a further DOWN with no resolve before it is still deduplicated.
func TestDownAfterRecoveredDelivers(t *testing.T) {
	d := &capturingDeliverer{}
	clk := runtimetest.NewClock(time.Unix(1_000_000, 0), 0)
	p := resolutionPipeline(d, clk, Config{DedupWindow: 5 * time.Minute, CorrelationWindow: 5 * time.Minute})
	ctx := context.Background()

	_ = p.Process(ctx, gatusEvent(t, "web", "DOWN"))
	clk.Advance(time.Minute)
	_ = p.Process(ctx, gatusEvent(t, "web", "RECOVERED"))
	clk.Advance(time.Minute)
	_ = p.Process(ctx, gatusEvent(t, "web", "DOWN"))

	want := []string{"DOWN Gatus apps/web", "RECOVERED Gatus apps/web", "DOWN Gatus apps/web"}
	if got := titles(d); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("DOWN, RECOVERED, DOWN inside the window must deliver all three; delivered %q", got)
	}

	// The endpoint is down again with no resolve since the last DOWN: a repeat.
	clk.Advance(time.Minute)
	_ = p.Process(ctx, gatusEvent(t, "web", "DOWN"))
	if d.count() != 3 {
		t.Fatalf("a repeated DOWN with no resolve between must still dedup; delivered %q", titles(d))
	}
}

// TestRepeatedDownsWithoutResolveStillDedup proves the dedup window still holds
// for repeats that no resolve separates, with both windows at their defaults.
func TestRepeatedDownsWithoutResolveStillDedup(t *testing.T) {
	d := &capturingDeliverer{}
	clk := runtimetest.NewClock(time.Unix(1_000_000, 0), 0)
	p := resolutionPipeline(d, clk, Config{DedupWindow: 5 * time.Minute, CorrelationWindow: 5 * time.Minute})
	ctx := context.Background()

	for i := 0; i < 4; i++ {
		_ = p.Process(ctx, gatusEvent(t, "web", "DOWN"))
		clk.Advance(time.Minute)
	}
	if d.count() != 1 {
		t.Fatalf("four DOWNs with no resolve inside the window must deliver one; delivered %q", titles(d))
	}
}

// TestRecoveredRearmsEveryFiringLeaf proves the resolve clears the firing
// entries on every leaf the firing reached, not only the leaves the resolve
// itself routed to. Here firing fans out to ops and oncall with a 15m
// repeat_after while the resolve routes to quiet.
func TestRecoveredRearmsEveryFiringLeaf(t *testing.T) {
	d := &capturingDeliverer{}
	clk := runtimetest.NewClock(time.Unix(1_000_000, 0), 0)
	p := resolutionPipeline(d, clk, Config{Router: stateRouter(), DedupWindow: 5 * time.Minute, CorrelationWindow: 5 * time.Minute})
	ctx := context.Background()

	crit := func(st alert.State) alert.Alert {
		a := stateAlert("c1", "health_status", st)
		a.Severity = "critical"
		return a
	}
	_ = p.Process(ctx, crit(alert.StateFiring))
	clk.Advance(time.Minute)
	_ = p.Process(ctx, crit(alert.StateResolved))
	clk.Advance(time.Minute)
	_ = p.Process(ctx, crit(alert.StateFiring))

	chs := d.channels()
	if countChannel(chs, "ops") != 2 || countChannel(chs, "oncall") != 2 || countChannel(chs, "quiet") != 1 {
		t.Fatalf("firing after a delivered resolve must fire again on both fanned leaves; channels = %v", chs)
	}
}

// TestRecoveredDoesNotRearmOtherKeys guards the scope of the clear: a resolve
// for one endpoint leaves another endpoint's firing window in place.
func TestRecoveredDoesNotRearmOtherKeys(t *testing.T) {
	d := &capturingDeliverer{}
	clk := runtimetest.NewClock(time.Unix(1_000_000, 0), 0)
	p := resolutionPipeline(d, clk, Config{DedupWindow: 5 * time.Minute, CorrelationWindow: 5 * time.Minute})
	ctx := context.Background()

	_ = p.Process(ctx, gatusEvent(t, "web", "DOWN"))
	clk.Advance(time.Minute)
	_ = p.Process(ctx, gatusEvent(t, "api", "RECOVERED"))
	clk.Advance(time.Minute)
	_ = p.Process(ctx, gatusEvent(t, "web", "DOWN"))

	want := []string{"DOWN Gatus apps/web", "RECOVERED Gatus apps/api"}
	if got := titles(d); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("a resolve for api must not re-arm web's DOWN; delivered %q", got)
	}
}

// TestUndeliveredResolveDoesNotRearm proves only a delivered resolve clears the
// firing windows. A resolve dropped by notify_on_resolved off, or one that could
// be neither delivered nor spooled, never reached anyone, so the next DOWN is
// still a repeat of the incident the operator last saw.
func TestUndeliveredResolveDoesNotRearm(t *testing.T) {
	t.Run("notify_on_resolved off", func(t *testing.T) {
		d := &capturingDeliverer{}
		clk := runtimetest.NewClock(time.Unix(1_000_000, 0), 0)
		off := false
		p := resolutionPipeline(d, clk, Config{DedupWindow: 5 * time.Minute, CorrelationWindow: 5 * time.Minute, NotifyOnResolved: &off})
		ctx := context.Background()

		_ = p.Process(ctx, gatusEvent(t, "web", "DOWN"))
		clk.Advance(time.Minute)
		_ = p.Process(ctx, gatusEvent(t, "web", "RECOVERED"))
		clk.Advance(time.Minute)
		_ = p.Process(ctx, gatusEvent(t, "web", "DOWN"))
		if d.count() != 1 {
			t.Fatalf("a dropped resolve must not re-arm; delivered %q", titles(d))
		}
	})
	t.Run("delivery and spool both failed", func(t *testing.T) {
		d := &fakeDeliverer{}
		s := &fakeSpooler{}
		clk := runtimetest.NewClock(time.Unix(1_000_000, 0), 0)
		p := newTestPipeline(d, s, clk, Config{DedupWindow: 5 * time.Minute, CorrelationWindow: 5 * time.Minute})
		ctx := context.Background()

		_ = p.Process(ctx, gatusEvent(t, "web", "DOWN"))
		clk.Advance(time.Minute)
		d.setFail(true)
		s.mu.Lock()
		s.enqErr = errors.New("disk full")
		s.mu.Unlock()
		if err := p.Process(ctx, gatusEvent(t, "web", "RECOVERED")); err == nil {
			t.Fatal("a resolve that could be neither delivered nor spooled must surface an error")
		}
		d.setFail(false)
		clk.Advance(time.Minute)
		_ = p.Process(ctx, gatusEvent(t, "web", "DOWN"))
		if d.count() != 1 {
			t.Fatalf("a lost resolve must not re-arm; delivered %d", d.count())
		}
	})
}

// TestRecoveredKeepsDigestCount proves the clear does not lose a repeat the
// digest has yet to report: a DOWN suppressed before the resolve still appears
// in the next digest.
func TestRecoveredKeepsDigestCount(t *testing.T) {
	d := &capturingDeliverer{}
	clk := runtimetest.NewClock(time.Unix(1_000_000, 0), 0)
	// Correlation off so the repeat lands on the dedup suppressor the digest reads.
	p := resolutionPipeline(d, clk, Config{DedupWindow: 5 * time.Minute, CorrelationWindow: 0})
	ctx := context.Background()

	_ = p.Process(ctx, gatusEvent(t, "web", "DOWN"))
	clk.Advance(time.Minute)
	_ = p.Process(ctx, gatusEvent(t, "web", "DOWN")) // suppressed repeat
	clk.Advance(time.Minute)
	_ = p.Process(ctx, gatusEvent(t, "web", "RECOVERED"))

	p.emitDigest(ctx)
	d.mu.Lock()
	last := d.sent[len(d.sent)-1].notif
	d.mu.Unlock()
	if !strings.Contains(last.Body, "DOWN Gatus apps/web: 1 suppressed") {
		t.Fatalf("the digest must still report the DOWN suppressed before the resolve; last delivery %q / %q", last.Title, last.Body)
	}

	// The next DOWN opens a new incident, so it does not carry the old
	// incident's suppressed count.
	clk.Advance(time.Minute)
	_ = p.Process(ctx, gatusEvent(t, "web", "DOWN"))
	d.mu.Lock()
	last = d.sent[len(d.sent)-1].notif
	d.mu.Unlock()
	if last.Title != "DOWN Gatus apps/web" || strings.Contains(last.Body, "suppressed since") {
		t.Fatalf("the DOWN after a resolve must fire clean; last delivery %q / %q", last.Title, last.Body)
	}
}
