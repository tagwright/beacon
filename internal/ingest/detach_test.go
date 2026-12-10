// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package ingest

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/tagwright/beacon/internal/alert"
)

// Delivery runs on its own context with its own deadline, not on the caller's
// request context, so a caller that gives up (a webhook client timing out)
// does not abort the delivery it asked for.

// blockingEmit stands in for the delivery path. It signals when delivery
// starts, holds until released, then records how its context ended.
type blockingEmit struct {
	started  chan struct{}
	release  chan struct{}
	finished chan struct{}
	ctxErr   error
}

func newBlockingEmit() *blockingEmit {
	return &blockingEmit{
		started:  make(chan struct{}),
		release:  make(chan struct{}),
		finished: make(chan struct{}),
	}
}

func (b *blockingEmit) emit(ctx context.Context, a alert.Alert) error {
	close(b.started)
	<-b.release
	b.ctxErr = ctx.Err()
	close(b.finished)
	return nil
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// TestIngestCallerCancelDoesNotCancelDelivery proves a caller that cancels
// mid-delivery leaves the delivery running to completion, and that the handler
// stops waiting once its caller has gone.
func TestIngestCallerCancelDoesNotCancelDelivery(t *testing.T) {
	b := newBlockingEmit()
	srv := NewServer(Options{Auth: NoAuth{}, Emit: b.emit, DeliveryTimeout: time.Minute})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest(http.MethodPost, "/alert/native", bytes.NewReader(nativeBody(time.Now()))).WithContext(ctx)
	served := make(chan struct{})
	go func() {
		srv.Handler().ServeHTTP(httptest.NewRecorder(), req)
		close(served)
	}()

	waitClosed(t, b.started, "delivery to start")
	cancel()

	select {
	case <-served:
	case <-time.After(2 * time.Second):
		t.Errorf("the handler must return once its caller cancels, not hold on the delivery")
	}

	close(b.release)
	waitClosed(t, b.finished, "delivery to finish")
	waitClosed(t, served, "the handler to return")
	if b.ctxErr != nil {
		t.Fatalf("a caller that cancels mid-delivery must not cancel the delivery; the delivery context ended with %v", b.ctxErr)
	}
}

// TestIngestDeliveryHasOwnDeadline proves the detached delivery context carries
// a deadline of its own: the configured one, or the default when none is set.
func TestIngestDeliveryHasOwnDeadline(t *testing.T) {
	cases := []struct {
		name    string
		timeout time.Duration
		want    time.Duration
	}{
		{"configured", 90 * time.Second, 90 * time.Second},
		{"default", 0, defaultDeliveryTimeout},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var deadline time.Time
			var has bool
			emit := func(ctx context.Context, a alert.Alert) error {
				deadline, has = ctx.Deadline()
				return nil
			}
			srv := NewServer(Options{Auth: NoAuth{}, Emit: emit, DeliveryTimeout: tc.timeout})
			before := time.Now()
			rec := post(t, srv.Handler(), "/alert/native", nativeBody(time.Now()), nil)
			after := time.Now()
			if rec.Code != http.StatusOK {
				t.Fatalf("code = %d, want 200", rec.Code)
			}
			if !has {
				t.Fatal("the delivery context must carry its own deadline")
			}
			if deadline.Before(before.Add(tc.want)) || deadline.After(after.Add(tc.want)) {
				t.Fatalf("delivery deadline %v is not %v after the request", deadline.Sub(before), tc.want)
			}
		})
	}
}

// TestIngestDeliveryFailureAnswers502 proves a patient caller still learns when
// an alert could be neither delivered nor spooled.
func TestIngestDeliveryFailureAnswers502(t *testing.T) {
	emit := func(ctx context.Context, a alert.Alert) error {
		return errors.New("delivery and spool both failed")
	}
	srv := NewServer(Options{Auth: NoAuth{}, Emit: emit})
	rec := post(t, srv.Handler(), "/alert/native", nativeBody(time.Now()), nil)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("code = %d, want 502", rec.Code)
	}
}
