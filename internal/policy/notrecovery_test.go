// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package policy

import (
	"context"
	"testing"
	"time"

	"github.com/tagwright/beacon/internal/alert"
	"github.com/tagwright/beacon/internal/clock"
	"github.com/tagwright/core/runtime/runtimetest"
)

// TestNotRecoveryResolveDropped proves a resolve its source marked as not a
// recovery is recorded in history and then dropped, and that, never delivered,
// it does not re-arm the incident's firing windows.
func TestNotRecoveryResolveDropped(t *testing.T) {
	d := &capturingDeliverer{}
	rec := &recordingHistory{}
	clk := runtimetest.NewClock(time.Unix(1_000_000, 0), 0)
	p := resolutionPipeline(d, clk, Config{DedupWindow: 5 * time.Minute, CorrelationWindow: 5 * time.Minute, History: rec})

	die := stateAlert("web", "die", alert.StateFiring)
	die.Channel = "ops"
	if err := p.Process(context.Background(), die); err != nil {
		t.Fatal(err)
	}
	start := stateAlert("web", "health_status", alert.StateResolved)
	start.Channel = "ops"
	start.NotRecovery = true
	clk.Advance(time.Minute)
	if err := p.Process(context.Background(), start); err != nil {
		t.Fatal(err)
	}
	if d.count() != 1 {
		t.Fatalf("a resolve marked not a recovery must not be delivered; delivered %d", d.count())
	}
	if rec.count() != 2 {
		t.Fatalf("the dropped resolve must still be recorded in history; recorded %d", rec.count())
	}
	// Not delivered, so the die's correlation window still holds the floor.
	unhealthy := stateAlert("web", "health_status", alert.StateFiring)
	unhealthy.Channel = "ops"
	clk.Advance(time.Minute)
	if err := p.Process(context.Background(), unhealthy); err != nil {
		t.Fatal(err)
	}
	if d.count() != 1 {
		t.Fatalf("a dropped resolve must not re-arm the incident; delivered %d", d.count())
	}
}

// TestNotRecoveryIgnoredOnFiring proves the policy drops only resolves that
// carry the mark: a firing alert carrying it still delivers.
func TestNotRecoveryIgnoredOnFiring(t *testing.T) {
	d := &capturingDeliverer{}
	p := resolutionPipeline(d, clock.Real{}, Config{DedupWindow: time.Minute, CorrelationWindow: 0})
	a := stateAlert("web", "health_status", alert.StateFiring)
	a.Channel = "ops"
	a.NotRecovery = true
	if err := p.Process(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	if d.count() != 1 {
		t.Fatalf("the mark must not drop a firing alert; delivered %d", d.count())
	}
}

// TestFiringIsPerEvent proves the state engine answers for the event kind, not
// just "something fired": a die does not read as an unhealthy, an unhealthy
// does, and a resolve clears it.
func TestFiringIsPerEvent(t *testing.T) {
	d := &capturingDeliverer{}
	p := resolutionPipeline(d, clock.Real{}, Config{DedupWindow: time.Minute, CorrelationWindow: 0})
	healthy := stateAlert("web", "health_status", alert.StateResolved)
	healthy.Channel = "ops"
	process := func(event string, st alert.State) {
		t.Helper()
		a := stateAlert("web", event, st)
		a.Channel = "ops"
		if err := p.Process(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}

	if p.Firing(healthy) {
		t.Fatal("nothing fired yet")
	}
	process("die", alert.StateFiring)
	if p.Firing(healthy) {
		t.Fatal("a die must not read as health_status firing")
	}
	process("health_status", alert.StateFiring)
	if !p.Firing(healthy) {
		t.Fatal("an unhealthy must read as health_status firing")
	}
	other := stateAlert("db", "health_status", alert.StateResolved)
	if p.Firing(other) {
		t.Fatal("another container's unhealthy must not read as this one's")
	}
	process("health_status", alert.StateResolved)
	if p.Firing(healthy) {
		t.Fatal("a resolve must clear the incident")
	}
}
