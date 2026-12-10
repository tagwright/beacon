// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package policy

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
	"github.com/tagwright/beacon/internal/history"
)

// healthyFor is the healthy resolve the watch path asks Firing about, with the
// watch path's dedup key (container id and event kind).
func healthyFor(container, id string) alert.Alert {
	a := stateAlert(container, "health_status", alert.StateResolved)
	a.DedupKey = id + "|health_status"
	return a
}

func newStore(t *testing.T, dir string) *history.Store {
	t.Helper()
	s, err := history.New(dir, 0, 0, clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestRebuildFromHistoryAfterRestart proves a pipeline built over a history
// store knows what the pipeline before it left firing: an unhealthy with no
// resolve after it, but not one a resolve ended, and not a die.
func TestRebuildFromHistoryAfterRestart(t *testing.T) {
	dir := t.TempDir()
	before := resolutionPipeline(&capturingDeliverer{}, clock.Real{}, Config{DedupWindow: time.Minute, History: newStore(t, dir)})
	for _, step := range []struct {
		container, event string
		state            alert.State
	}{
		{"web", "health_status", alert.StateFiring},
		{"db", "health_status", alert.StateFiring},
		{"db", "health_status", alert.StateResolved},
		{"api", "die", alert.StateFiring},
	} {
		a := stateAlert(step.container, step.event, step.state)
		a.Channel = "ops"
		if err := before.Process(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}

	after := resolutionPipeline(&capturingDeliverer{}, clock.Real{}, Config{DedupWindow: time.Minute, History: newStore(t, dir)})
	if !after.Firing(healthyFor("web", "c-web")) {
		t.Error("an unhealthy with no resolve after it must read as firing after a restart")
	}
	if after.Firing(healthyFor("db", "c-db")) {
		t.Error("an unhealthy a resolve ended must not read as firing after a restart")
	}
	if after.Firing(healthyFor("api", "c-api")) {
		t.Error("a die must not read as health_status firing after a restart")
	}
}

// TestHistoryRecordCarriesIncident proves the record names the incident the
// state engine tracks, which is what a rebuild keys on.
func TestHistoryRecordCarriesIncident(t *testing.T) {
	store := newStore(t, t.TempDir())
	p := resolutionPipeline(&capturingDeliverer{}, clock.Real{}, Config{DedupWindow: time.Minute, History: store})
	a := stateAlert("web", "health_status", alert.StateFiring)
	a.DedupKey = "c-web|health_status"
	if err := p.Process(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	all, err := store.All()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].Incident != "web" || all[0].DedupKey != "c-web|health_status" {
		t.Fatalf("the record must carry the incident key web, got %+v", all)
	}
}

// TestRebuildReadsLegacyRecords proves a record written before records carried
// an incident key still counts, matched by the watch path's dedup key: a
// legacy unhealthy is firing, a legacy die is not health, and a resolve with
// the same dedup key, legacy or current, ends it.
func TestRebuildReadsLegacyRecords(t *testing.T) {
	legacy := func(dedupKey, event, state string) history.Record {
		return history.Record{Source: "watch", Event: event, State: state, Channel: "ops", DedupKey: dedupKey}
	}
	cases := []struct {
		name    string
		records []history.Record
		firing  bool
	}{
		{"legacy unhealthy", []history.Record{legacy("c-web|health_status", "health_status", "firing")}, true},
		{"legacy die", []history.Record{legacy("c-web|die", "die", "firing")}, false},
		{"another container", []history.Record{legacy("c-db|health_status", "health_status", "firing")}, false},
		{"legacy resolve after", []history.Record{
			legacy("c-web|health_status", "health_status", "firing"),
			legacy("c-web|health_status", "health_status", "resolved"),
		}, false},
		{"current resolve after", []history.Record{
			legacy("c-web|health_status", "health_status", "firing"),
			{Source: "watch", Event: "health_status", State: "resolved", Channel: "ops", DedupKey: "c-web|health_status", Incident: "web"},
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newStore(t, t.TempDir())
			for _, r := range tc.records {
				if err := store.Record(r); err != nil {
					t.Fatal(err)
				}
			}
			p := resolutionPipeline(&capturingDeliverer{}, clock.Real{}, Config{DedupWindow: time.Minute, History: store})
			if got := p.Firing(healthyFor("web", "c-web")); got != tc.firing {
				t.Fatalf("Firing = %v, want %v", got, tc.firing)
			}
		})
	}
}

// TestRecoveryEndsLegacyFiring proves the resolve a rebuilt legacy unhealthy
// lets through ends it, so the next start reads as nothing fired.
func TestRecoveryEndsLegacyFiring(t *testing.T) {
	store := newStore(t, t.TempDir())
	if err := store.Record(history.Record{Source: "watch", Event: "health_status", State: "firing", DedupKey: "c-web|health_status"}); err != nil {
		t.Fatal(err)
	}
	d := &capturingDeliverer{}
	p := resolutionPipeline(d, clock.Real{}, Config{DedupWindow: time.Minute, History: store})
	healthy := healthyFor("web", "c-web")
	if !p.Firing(healthy) {
		t.Fatal("the legacy unhealthy must read as firing")
	}
	healthy.Channel = "ops"
	if err := p.Process(context.Background(), healthy); err != nil {
		t.Fatal(err)
	}
	if p.Firing(healthy) {
		t.Fatal("the recovery must end the legacy firing")
	}
}

// failingReader is a history store whose read fails.
type failingReader struct{ recordingHistory }

func (f *failingReader) Scan(func(history.Record)) error {
	return errors.New("history dir unreadable")
}

// TestRebuildReadFailureWarns proves a history store that cannot be read
// leaves the state empty and logs a WARN with the error, and the pipeline
// still delivers.
func TestRebuildReadFailureWarns(t *testing.T) {
	var logs bytes.Buffer
	d := &capturingDeliverer{}
	p := New(d, &fakeSpooler{}, clock.Real{}, Config{
		DedupWindow: time.Minute, MaxAttempts: 1, WatchDefault: "fleet", History: &failingReader{},
	}, slog.New(slog.NewTextHandler(&logs, nil)))
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "history dir unreadable") {
		t.Fatalf("a failed history read must log a WARN with the error; log:\n%s", logs.String())
	}
	healthy := healthyFor("web", "c-web")
	if p.Firing(healthy) {
		t.Fatal("nothing was read, so nothing is firing")
	}
	healthy.Channel = "ops"
	if err := p.Process(context.Background(), healthy); err != nil {
		t.Fatal(err)
	}
	if d.count() != 1 {
		t.Fatalf("the pipeline must still deliver; delivered %d", d.count())
	}
}
