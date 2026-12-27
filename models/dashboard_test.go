package models

import (
	"testing"
)

// dashboard_test.go — pure-logic tests for the dashboard helpers.
// BuildFleetOverview is DB-bound; it has coverage in the integration
// suite. The helpers tested here are what make the aggregation
// correct, so a regression lands in this file first.

// TestMedianInt_odd confirms the straightforward odd-length case.
func TestMedianInt_odd(t *testing.T) {
	if got := medianInt([]int{10, 30, 20}); got != 20 {
		t.Errorf("median [10,30,20]: got %d, want 20", got)
	}
}

// TestMedianInt_even averages the two middle elements and rounds
// down — the dashboard reads cleaner with an integer, so we lock
// the rounding direction.
func TestMedianInt_even(t *testing.T) {
	if got := medianInt([]int{10, 20, 30, 40}); got != 25 {
		t.Errorf("median [10..40]: got %d, want 25", got)
	}
	// Rounds-down case: (20+21)/2 == 20, not 20.5.
	if got := medianInt([]int{20, 21}); got != 20 {
		t.Errorf("median [20,21]: got %d, want 20 (rounds down)", got)
	}
}

// TestMedianInt_empty guards the empty-fleet case so BuildFleetOverview
// can render a blank dashboard without a divide-by-zero.
func TestMedianInt_empty(t *testing.T) {
	if got := medianInt(nil); got != 0 {
		t.Errorf("median nil: got %d, want 0", got)
	}
	if got := medianInt([]int{}); got != 0 {
		t.Errorf("median []: got %d, want 0", got)
	}
}

// TestMedianInt_doesNotMutateInput anchors the defensive copy
// medianInt does before sorting. Callers pass risk-score slices
// derived from a DB query; corrupting them would quietly break
// later reads.
func TestMedianInt_doesNotMutateInput(t *testing.T) {
	in := []int{30, 10, 20}
	_ = medianInt(in)
	if in[0] != 30 || in[1] != 10 || in[2] != 20 {
		t.Errorf("input mutated: %v", in)
	}
}

// TestSortedKeys_stableOrder guards the MITRE technique list that
// the dashboard surfaces. A map iteration in Go is randomised, so
// without this helper two consecutive calls would render different
// orderings — a lousy UX for a thesis screenshot.
func TestSortedKeys_stableOrder(t *testing.T) {
	set := map[string]struct{}{
		"T1621":     {},
		"T1566":     {},
		"T1566.002": {},
		"T1528":     {},
	}
	a := sortedKeys(set)
	b := sortedKeys(set)
	if len(a) != len(b) {
		t.Fatalf("lengths differ: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Errorf("order differs at %d: %q vs %q", i, a[i], b[i])
		}
	}
	// Alphabetical.
	want := []string{"T1528", "T1566", "T1566.002", "T1621"}
	for i, w := range want {
		if a[i] != w {
			t.Errorf("sort order at %d: got %q, want %q", i, a[i], w)
		}
	}
}
