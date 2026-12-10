// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package policy

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/tagwright/beacon/internal/clock"
)

// TestFailedSpoolReplayIsLogged proves a spooled alert whose replay delivery
// fails leaves a WARN naming the channel, the dedup key and the delivery
// error. Before this, the alert stayed spooled and the log said nothing.
func TestFailedSpoolReplayIsLogged(t *testing.T) {
	logs := &lockedBuffer{}
	d, s := &fakeDeliverer{fail: true}, &fakeSpooler{}
	p := New(d, s, clock.Real{}, Config{MaxAttempts: 1}, slog.New(slog.NewTextHandler(logs, nil)))

	a := watchAlert("c1", "die")
	a.DedupKey = "c1|die"
	if err := s.Enqueue(a); err != nil {
		t.Fatal(err)
	}
	p.replayOnce(context.Background())

	if n, _ := s.Len(); n != 1 {
		t.Fatalf("a failed replay must leave the alert spooled, Len = %d", n)
	}
	out := logs.String()
	for _, want := range []string{"level=WARN", "spool replay", "channel=ops", "dedup_key=c1|die", "channel down"} {
		if !strings.Contains(out, want) {
			t.Errorf("replay failure log lacks %q; log:\n%s", want, out)
		}
	}

	// A successful replay stays quiet.
	logs2 := &lockedBuffer{}
	d2, s2 := &fakeDeliverer{}, &fakeSpooler{}
	p2 := New(d2, s2, clock.Real{}, Config{MaxAttempts: 1}, slog.New(slog.NewTextHandler(logs2, nil)))
	_ = s2.Enqueue(a)
	p2.replayOnce(context.Background())
	if strings.Contains(logs2.String(), "WARN") {
		t.Errorf("a delivered replay must not warn; log:\n%s", logs2.String())
	}
}
