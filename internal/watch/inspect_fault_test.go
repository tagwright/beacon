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

	"github.com/tagwright/beacon/internal/clock"
	"github.com/tagwright/core/runtime"
	"github.com/tagwright/core/runtime/runtimetest"
)

// TestRestartLoopInspectFailureIsLogged injects an Inspect fault on a start
// event. The restart-loop check cannot read the restart count, so it can raise
// nothing, and it must say so in the log with the container and the error.
func TestRestartLoopInspectFailureIsLogged(t *testing.T) {
	rt := runtimetest.New()
	rt.Containers = []runtime.Container{{ID: "c1", Name: "web", RestartCount: 5}}
	rt.Faults.Inspect = errors.New("inspect: daemon went away")
	var logs bytes.Buffer
	s := New(rt, Config{DefaultChannel: "ops", RestartThreshold: 3, RestartWindow: time.Minute},
		clock.Real{}, slog.New(slog.NewTextHandler(&logs, nil)))
	c := &collector{}

	s.handle(context.Background(), runtime.Event{Type: runtime.EventStart, ID: "c1", Name: "web", Labels: beaconLabels()}, c.emit)

	if len(c.alerts) != 0 {
		t.Fatalf("no alert can be raised without the restart count, got %d", len(c.alerts))
	}
	out := logs.String()
	for _, want := range []string{"level=WARN", "restart", "container=web", "inspect: daemon went away"} {
		if !strings.Contains(out, want) {
			t.Errorf("inspect failure log lacks %q; log:\n%s", want, out)
		}
	}
}
