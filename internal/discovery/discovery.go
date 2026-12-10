// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

// Package discovery parses beacon's opt-in label grammar off a container's
// labels. A label names intent (which events matter, which channel, how to
// tune dedup and suppression); it never carries a URL, a token, or an
// endpoint, because container labels are readable by anything that can reach
// the socket.
//
// The primary namespace is beacon.* and the portable alias is
// tagwright.notify.*, mirroring the suite convention (aboard.* / tagwright.auth.*).
// Setting the same key under both prefixes with different values is a
// validation error.
package discovery

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	// Prefix is beacon's primary label namespace.
	Prefix = "beacon."
	// AliasPrefix is the portable alias namespace.
	AliasPrefix = "tagwright.notify."
)

// DefaultEvents is the event set a container opts into when it sets
// beacon.enable but does not name beacon.on. These are the lifecycle and
// health events worth alerting on by default.
//
// NOTE: as of core v0.6.0 (pinned in go.mod) the core watch gap is closed.
// core's Watch surfaces die, oom, and health_status directly, so beacon raises
// alerts on all three off the event stream (see internal/watch, beaconKind).
// restart is covered differently: core exposes RestartCount on Inspect rather
// than as an event, and restart-loop detection is beacon's own policy over that
// count. See docs/DECISIONS.md, "The core watch gap", for the resolution. The
// grammar names the full set so the label contract stays stable.
var DefaultEvents = []string{"die", "oom", "health_status", "restart"}

// Suffixes lists every label suffix beacon accepts, under either prefix. Parse
// consults each one, docs/LABELS.md lists each one, and a guard test keeps all
// three true. A suffix under Prefix or AliasPrefix that is not here is a typo.
var Suffixes = []string{"enable", "channel", "on", "exclude", "min-interval", "name", "severity"}

// KnownEvents lists every event name beacon accepts in beacon.on and
// beacon.exclude.
var KnownEvents = []string{"die", "oom", "health_status", "restart"}

// Problem is one label the grammar does not accept.
type Problem struct {
	// Key is the label key as the container carries it.
	Key string
	// Value is the label's value for an unknown suffix, or the unknown event
	// name for an unknown event.
	Value string
	// Kind is ProblemUnknownSuffix or ProblemUnknownEvent.
	Kind string
}

const (
	ProblemUnknownSuffix = "unknown-suffix"
	ProblemUnknownEvent  = "unknown-event"
)

// Problems reports every label under beacon's namespaces that the grammar
// ignores: a suffix it does not know, or an event name in beacon.on or
// beacon.exclude it does not know. Parse still ignores them, so a typo turns
// alerting off, and the caller is expected to warn.
func Problems(labels map[string]string) []Problem {
	var out []Problem
	for key, val := range labels {
		suffix, ok := suffixOf(key)
		if !ok {
			continue
		}
		switch {
		case !contains(Suffixes, suffix):
			out = append(out, Problem{Key: key, Value: val, Kind: ProblemUnknownSuffix})
		case suffix == "on" || suffix == "exclude":
			for _, e := range splitList(val) {
				if !contains(KnownEvents, e) {
					out = append(out, Problem{Key: key, Value: e, Kind: ProblemUnknownEvent})
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Key != out[j].Key {
			return out[i].Key < out[j].Key
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// suffixOf returns the part of a label key after beacon's primary or alias
// prefix, and false for a key outside both namespaces.
func suffixOf(key string) (string, bool) {
	if s, ok := strings.CutPrefix(key, Prefix); ok {
		return s, true
	}
	return strings.CutPrefix(key, AliasPrefix)
}

func contains(list []string, v string) bool {
	for _, e := range list {
		if e == v {
			return true
		}
	}
	return false
}

// Spec is the parsed per-container beacon configuration.
type Spec struct {
	// Enabled is true when the enable label is truthy.
	Enabled bool
	// Channel is the operator-named channel to route this container's
	// alerts to. Empty means the operator-level default.
	Channel string
	// On is the set of events that raise an alert. Empty means DefaultEvents.
	On []string
	// Exclude is the set of events to drop from On (or from DefaultEvents).
	Exclude []string
	// MinInterval is the minimum time between delivered alerts for this
	// container, following airlock's storm grammar (first fires, repeats
	// within the window are digested). Zero means no per-container floor.
	MinInterval time.Duration
	// Name is a human-friendly name for the container in the alert. Empty
	// falls back to the container name.
	Name string
	// Severity is the container's beacon.severity enrichment label, a separate
	// routing match attribute (not a Level override). Empty when unset.
	Severity string
	// Labels is the container's raw label map, passed through so a routing rule
	// can match on any container label. It is the labels as seen on the socket.
	Labels map[string]string
}

// truthy reports whether a label value is an opt-in truthy value.
func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true
	}
	return false
}

// Parse reads beacon's label grammar off a container's labels. It reconciles
// the primary and alias namespaces, erroring when both set the same key to
// different values.
func Parse(labels map[string]string) (Spec, error) {
	get := func(suffix string) (string, error) {
		p, pok := labels[Prefix+suffix]
		a, aok := labels[AliasPrefix+suffix]
		switch {
		case pok && aok && p != a:
			return "", fmt.Errorf("beacon: label %q and alias %q disagree", Prefix+suffix, AliasPrefix+suffix)
		case pok:
			return p, nil
		case aok:
			return a, nil
		default:
			return "", nil
		}
	}

	var spec Spec

	enable, err := get("enable")
	if err != nil {
		return Spec{}, err
	}
	spec.Enabled = truthy(enable)

	if spec.Channel, err = get("channel"); err != nil {
		return Spec{}, err
	}
	on, err := get("on")
	if err != nil {
		return Spec{}, err
	}
	spec.On = splitList(on)
	exclude, err := get("exclude")
	if err != nil {
		return Spec{}, err
	}
	spec.Exclude = splitList(exclude)
	if spec.Name, err = get("name"); err != nil {
		return Spec{}, err
	}

	interval, err := get("min-interval")
	if err != nil {
		return Spec{}, err
	}
	if interval != "" {
		d, perr := time.ParseDuration(interval)
		if perr != nil {
			return Spec{}, fmt.Errorf("beacon: min-interval %q: %w", interval, perr)
		}
		spec.MinInterval = d
	}

	if spec.Severity, err = get("severity"); err != nil {
		return Spec{}, err
	}

	// Raw label passthrough: routing rules match against the labels exactly as
	// the container carries them, so beacon.* enrichment and arbitrary operator
	// labels are both match inputs.
	if len(labels) > 0 {
		spec.Labels = make(map[string]string, len(labels))
		for k, v := range labels {
			spec.Labels[k] = v
		}
	}

	return spec, nil
}

// Events returns the effective event set for a spec: On (or DefaultEvents)
// minus Exclude.
func (s Spec) Events() []string {
	base := s.On
	if len(base) == 0 {
		base = DefaultEvents
	}
	excluded := make(map[string]struct{}, len(s.Exclude))
	for _, e := range s.Exclude {
		excluded[e] = struct{}{}
	}
	out := make([]string, 0, len(base))
	for _, e := range base {
		if _, drop := excluded[e]; !drop {
			out = append(out, e)
		}
	}
	return out
}

// Wants reports whether the spec's effective event set includes the given
// event kind.
func (s Spec) Wants(event string) bool {
	for _, e := range s.Events() {
		if e == event {
			return true
		}
	}
	return false
}

func splitList(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
