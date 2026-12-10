// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 techgaud

package discovery

import (
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Level 3 guards over the label surface. A typo in a label-driven tool turns a
// feature off without a word, so the accepted set has to be one set: what the
// code consults, what the docs list and what Problems accepts.

func sorted(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// sample is a value for each suffix that changes the parsed Spec, so the guard
// can see that Parse read it.
var sample = map[string]string{
	"enable":       "true",
	"channel":      "ops",
	"on":           "die",
	"exclude":      "oom",
	"min-interval": "7m",
	"name":         "Friendly",
	"severity":     "critical",
}

// unconsulted returns the suffixes whose label, set alone under either prefix,
// leaves the parsed Spec identical to an empty label set, meaning parse never
// read them. The Labels passthrough is the raw map, so it is cleared first.
func unconsulted(suffixes []string, parse func(map[string]string) (Spec, error)) []string {
	base, _ := parse(nil)
	var out []string
	for _, suf := range suffixes {
		val, ok := sample[suf]
		if !ok {
			val = "x"
		}
		for _, prefix := range []string{Prefix, AliasPrefix} {
			spec, err := parse(map[string]string{prefix + suf: val})
			spec.Labels = nil
			if err != nil || reflect.DeepEqual(spec, base) {
				out = append(out, prefix+suf)
			}
		}
	}
	return out
}

func TestEverySuffixIsConsulted(t *testing.T) {
	if got := unconsulted(Suffixes, Parse); len(got) != 0 {
		t.Fatalf("accepted suffixes Parse never reads: %v", got)
	}
	if got, want := sorted(Suffixes), sorted(keys(sample)); !reflect.DeepEqual(got, want) {
		t.Fatalf("Suffixes %v and the guard's sample values %v differ, add a sample for the new suffix", got, want)
	}
}

// TestUnconsultedSuffixGuardGoesRed is the committed negative fixture: a
// suffix that is accepted but never read must be caught.
func TestUnconsultedSuffixGuardGoesRed(t *testing.T) {
	planted := append(append([]string(nil), Suffixes...), "planted")
	got := unconsulted(planted, Parse)
	want := []string{Prefix + "planted", AliasPrefix + "planted"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("guard on a planted unconsulted suffix = %v, want %v", got, want)
	}
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

var rowKey = regexp.MustCompile("(?m)^\\| `([^`]+)` \\|")

// docSection returns the first-column code spans of the table under the
// "## <heading>" section of a markdown document.
func docSection(md, heading string) []string {
	i := strings.Index(md, "\n## "+heading+"\n")
	if i < 0 {
		return nil
	}
	rest := md[i+1:]
	if j := strings.Index(rest[3:], "\n## "); j >= 0 {
		rest = rest[:j+3]
	}
	var out []string
	for _, m := range rowKey.FindAllStringSubmatch(rest, -1) {
		out = append(out, m[1])
	}
	return out
}

func prefixed(suffixes []string) []string {
	var out []string
	for _, s := range suffixes {
		out = append(out, Prefix+s)
	}
	return out
}

// docDiff reports how the doc's lists differ from the code's.
func docDiff(md string) []string {
	var d []string
	if got, want := sorted(docSection(md, "Keys")), sorted(prefixed(Suffixes)); !reflect.DeepEqual(got, want) {
		d = append(d, "keys: doc "+strings.Join(got, ",")+" code "+strings.Join(want, ","))
	}
	if got, want := sorted(docSection(md, "Events")), sorted(KnownEvents); !reflect.DeepEqual(got, want) {
		d = append(d, "events: doc "+strings.Join(got, ",")+" code "+strings.Join(want, ","))
	}
	return d
}

func TestLabelsDocListsExactlyTheAcceptedSet(t *testing.T) {
	b, err := os.ReadFile("../../docs/LABELS.md")
	if err != nil {
		t.Fatal(err)
	}
	if d := docDiff(string(b)); len(d) != 0 {
		t.Fatalf("docs/LABELS.md and the code disagree: %v", d)
	}
}

// TestLabelsDocGuardGoesRed is the committed negative fixture: a doc that
// drops an accepted key, one that documents a key the code does not accept and
// one that drops an event must each be caught.
func TestLabelsDocGuardGoesRed(t *testing.T) {
	b, err := os.ReadFile("../../docs/LABELS.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	dropped := strings.Replace(doc, "| `beacon.name` |", "| `beacon.nom` |", 1)
	extra := strings.Replace(doc, "## Events\n", "## Events\n\n| `ghost` | x |\n", 1)
	extraKey := strings.Replace(doc, "| `beacon.name` |", "| `beacon.ghost` | x | y |\n| `beacon.name` |", 1)
	noEvent := strings.Replace(doc, "| `oom` |", "| `oomm` |", 1)
	for name, d := range map[string]string{"renamed key": dropped, "extra key": extraKey, "extra event": extra, "renamed event": noEvent} {
		if len(docDiff(d)) == 0 {
			t.Errorf("%s: the doc guard stayed green", name)
		}
	}
}

func TestProblemsUnknownSuffix(t *testing.T) {
	got := Problems(map[string]string{
		"beacon.enable":           "true",
		"beacon.enabel":           "true",
		"tagwright.notify.chanel": "ops",
		"traefik.enable":          "true",
	})
	want := []Problem{
		{Key: "beacon.enabel", Value: "true", Kind: ProblemUnknownSuffix},
		{Key: "tagwright.notify.chanel", Value: "ops", Kind: ProblemUnknownSuffix},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Problems = %+v, want %+v", got, want)
	}
}

func TestProblemsUnknownEvent(t *testing.T) {
	got := Problems(map[string]string{
		"beacon.enable":  "true",
		"beacon.on":      "die, dye ,oom",
		"beacon.exclude": "helth_status",
	})
	want := []Problem{
		{Key: "beacon.exclude", Value: "helth_status", Kind: ProblemUnknownEvent},
		{Key: "beacon.on", Value: "dye", Kind: ProblemUnknownEvent},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Problems = %+v, want %+v", got, want)
	}
}

func TestProblemsCleanLabelsReportNothing(t *testing.T) {
	labels := map[string]string{}
	for _, s := range Suffixes {
		labels[Prefix+s] = sample[s]
	}
	labels[Prefix+"on"] = strings.Join(KnownEvents, ",")
	if got := Problems(labels); len(got) != 0 {
		t.Fatalf("a fully valid label set reported %+v", got)
	}
}
