// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tagwright/beacon/internal/clock"
	"github.com/tagwright/beacon/internal/ingest"
	"github.com/tagwright/courier"
)

// A delivery that fails must log what the transport said, not the context
// error that stopped the retries, or the operator cannot tell a refused
// connection from a timeout.

// transportErr is the shape of a courier transport failure.
var transportErr = errors.New("beacon: ntfy: request to push.example: dial tcp 192.0.2.10:443: connect: connection refused")

// failingTransport fails every delivery with transportErr and counts attempts.
type failingTransport struct {
	mu    sync.Mutex
	calls int
	first chan struct{}
}

func (f *failingTransport) Deliver(_ context.Context, _ string, _ courier.Notification) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.calls == 1 && f.first != nil {
		close(f.first)
	}
	return transportErr
}

func (f *failingTransport) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// lockedBuffer is a log sink safe to read while another goroutine logs.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// TestDeliveryDeadlineLogsTransportError proves that when the delivery deadline
// ends the retries during a backoff, the spool warning carries the last
// transport error.
func TestDeliveryDeadlineLogsTransportError(t *testing.T) {
	logs := &lockedBuffer{}
	d, s := &failingTransport{}, &fakeSpooler{}
	p := New(d, s, clock.Real{}, Config{MaxAttempts: 3, InitialBackoff: time.Hour, MaxBackoff: time.Hour},
		slog.New(slog.NewTextHandler(logs, nil)))

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := p.Process(ctx, watchAlert("c1", "die")); err != nil {
		t.Fatalf("a failed delivery must spool, not error: %v", err)
	}
	if n, _ := s.Len(); n != 1 {
		t.Fatalf("spooled = %d, want 1", n)
	}
	if !strings.Contains(logs.String(), "connect: connection refused") {
		t.Fatalf("the spool warning must carry the transport error; log:\n%s", logs.String())
	}
}

// TestIngestCallerCancelLogsTransportError drives the live failure end to end
// through the ingest handler and the real pipeline: Gatus gives up during the
// in-line backoff. The retry must still run, and the spool warning must carry
// the transport's error text, not "context canceled".
func TestIngestCallerCancelLogsTransportError(t *testing.T) {
	logs := &lockedBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	d := &failingTransport{first: make(chan struct{})}
	s := &fakeSpooler{}
	p := New(d, s, clock.Real{}, Config{MaxAttempts: 2, InitialBackoff: 200 * time.Millisecond, MaxBackoff: time.Second}, logger)
	srv := ingest.NewServer(ingest.Options{Auth: ingest.NoAuth{}, Emit: p.Process, DefaultChannel: "ops", Logger: logger})

	body, _ := json.Marshal(map[string]string{"endpoint": "web", "group": "apps", "status": "DOWN", "description": "probe failed"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest(http.MethodPost, "/alert/gatus", bytes.NewReader(body)).WithContext(ctx)
	served := make(chan struct{})
	go func() {
		srv.Handler().ServeHTTP(httptest.NewRecorder(), req)
		close(served)
	}()

	select {
	case <-d.first:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the first delivery attempt")
	}
	cancel() // the caller times out during the backoff

	deadline := time.Now().Add(5 * time.Second)
	for {
		if n, _ := s.Len(); n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for the alert to spool")
		}
		time.Sleep(10 * time.Millisecond)
	}
	<-served

	if d.count() != 2 {
		t.Errorf("the caller leaving must not cut the in-line retry; attempts = %d, want 2", d.count())
	}
	out := logs.String()
	if !strings.Contains(out, "connect: connection refused") || strings.Contains(out, `error="context canceled"`) {
		t.Fatalf("the spool warning must carry the transport error, not the context error; log:\n%s", out)
	}
}

// TestDeliveryDeadlineCoversInlineSchedule proves the detached delivery
// deadline covers every in-line attempt and every backoff wait between them,
// with the waits following attempt's own doubling and cap.
func TestDeliveryDeadlineCoversInlineSchedule(t *testing.T) {
	cases := []struct {
		name         string
		attempts     int
		initial, max time.Duration
		want         time.Duration
	}{
		{"config defaults", 3, time.Second, 30 * time.Second, 3*attemptAllowance + 1*time.Second + 2*time.Second},
		{"capped waits", 5, 10 * time.Second, 15 * time.Second, 5*attemptAllowance + 10*time.Second + 3*15*time.Second},
		{"first wait above the cap", 2, time.Minute, 10 * time.Second, 2*attemptAllowance + time.Minute},
		{"no cap", 3, time.Second, 0, 3*attemptAllowance + 1*time.Second + 2*time.Second},
		{"single attempt", 1, time.Second, 30 * time.Second, attemptAllowance},
		{"unset attempts", 0, 0, 0, attemptAllowance},
	}
	for _, tc := range cases {
		if got := DeliveryDeadline(tc.attempts, tc.initial, tc.max); got != tc.want {
			t.Errorf("%s: DeliveryDeadline(%d, %v, %v) = %v, want %v", tc.name, tc.attempts, tc.initial, tc.max, got, tc.want)
		}
	}
}
