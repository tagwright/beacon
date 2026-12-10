// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package policy

import (
	"sync"

	"github.com/tagwright/beacon/internal/alert"
	"github.com/tagwright/beacon/internal/history"
	"github.com/tagwright/courier"
)

// stateEngine owns beacon's firing-to-resolved state. It runs before the router
// so a rule can match on state. A source reports the raw transition on the
// alert. The engine finalizes Alert.State, maintains a map of what is currently
// firing, and applies any up/down phrasing the source deferred to it. The map
// lives in memory and is rebuilt from the history store when beacon starts, so
// a restart of beacon does not forget an incident that was still firing.
//
// An orphan resolve (no prior firing seen, e.g. after a restart) still carries
// resolved and still notifies: the map only tracks prior firings, it never
// suppresses a resolve. Only a source that knows a resolve is not a recovery
// stops one, by setting Alert.NotRecovery.
type stateEngine struct {
	mu sync.Mutex
	// firing holds, per incident, the event kinds that fired since its last
	// resolve, so a source can ask what fired and not only whether anything
	// did. A die and an unhealthy on one container are different questions.
	firing map[string]map[string]bool
	// legacy holds the firings read from history records written before
	// records carried an incident key, keyed by dedup key and event kind (the
	// watch path's dedup key names the container). Only a rebuild fills it,
	// and a later resolve with the same dedup key and event clears it.
	legacy map[string]bool
}

func newStateEngine() *stateEngine {
	return &stateEngine{firing: make(map[string]map[string]bool), legacy: make(map[string]bool)}
}

// apply finalizes the alert's state and phrases it. It keys the firing map on
// the alert's correlation key (its incident identity), so it must run after
// normalize has filled that key.
func (e *stateEngine) apply(a *alert.Alert) {
	if a.State == "" {
		a.State = alert.StateFiring
	}
	e.mu.Lock()
	e.trackLocked(a.CorrelationKey, a.DedupKey, a.Event, a.State)
	e.mu.Unlock()
	PhraseStatus(a)
}

// trackLocked records one event against the incident id. A resolve ends the
// incident, every event kind on it, and any legacy firing with its dedup key
// and event. The caller holds mu.
func (e *stateEngine) trackLocked(id, dedupKey, event string, st alert.State) {
	if st == alert.StateResolved {
		delete(e.firing, id)
		delete(e.legacy, legacyKey(dedupKey, event))
		return
	}
	if e.firing[id] == nil {
		e.firing[id] = make(map[string]bool)
	}
	e.firing[id][event] = true
}

// rebuild replays the history store's records, oldest first, through the same
// bookkeeping apply does, so the map holds what was firing when the beacon
// that wrote them stopped. A record with no incident key came from a beacon
// that did not record one, and is tracked by its dedup key instead.
func (e *stateEngine) rebuild(scan func(func(history.Record)) error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return scan(func(r history.Record) {
		st := alert.State(r.State)
		if r.Incident != "" {
			e.trackLocked(r.Incident, r.DedupKey, r.Event, st)
			return
		}
		if r.DedupKey == "" {
			return
		}
		if st == alert.StateResolved {
			delete(e.legacy, legacyKey(r.DedupKey, r.Event))
		} else {
			e.legacy[legacyKey(r.DedupKey, r.Event)] = true
		}
	})
}

// firingOn reports whether event fired for the incident id since its last
// resolve, or, from history older than incident keys, for the dedup key.
func (e *stateEngine) firingOn(id, dedupKey, event string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.firing[id][event] || e.legacy[legacyKey(dedupKey, event)]
}

func legacyKey(dedupKey, event string) string {
	return dedupKey + "\x00" + event
}

// PhraseStatus applies the up/down phrasing the resolution engine owns for a
// source that reports only the raw transition. Today one style ships: "gatus",
// which prepends DOWN or RECOVERED, sets the level from the state, and records
// the status field, reproducing gatus.go's former self-phrased output at the
// delivery boundary. A source with no StatusStyle is left untouched.
func PhraseStatus(a *alert.Alert) {
	switch a.StatusStyle {
	case "gatus":
		status := "DOWN"
		level := courier.LevelError
		if a.State == alert.StateResolved {
			status = "RECOVERED"
			level = courier.LevelInfo
		}
		a.Notification.Title = status + " " + a.Notification.Title
		a.Notification.Level = level
		if a.Notification.Fields == nil {
			a.Notification.Fields = map[string]string{}
		}
		a.Notification.Fields["status"] = status
	}
}
