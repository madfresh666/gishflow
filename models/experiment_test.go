package models

import (
	"fmt"
	"math"
	"testing"
)

// experiment_test.go — pure-logic tests for the A/B framework.
// The DB-bound helpers (Create/Get/List/Conclude, Compute…)
// are covered by the integration suite; this file guards the
// assignment function and the statistical kernels, which are the
// only places silent correctness regressions can live.

// TestAssignVariant_deterministic locks the "same inputs same
// output" claim the paper rests on — if two consecutive calls
// gave different variants, every reproducibility statement
// elsewhere becomes false.
func TestAssignVariant_deterministic(t *testing.T) {
	v1 := AssignVariant(42, "alice@example.com")
	v2 := AssignVariant(42, "alice@example.com")
	if v1 != v2 {
		t.Errorf("determinism broke: %q vs %q", v1, v2)
	}
}

// TestAssignVariant_normalizesEmail locks the case-insensitive +
// trim behaviour. An operator who imports a group with
// "Alice@Example.COM " and another who types "alice@example.com"
// must land in the same bucket.
func TestAssignVariant_normalizesEmail(t *testing.T) {
	a := AssignVariant(1, "alice@example.com")
	b := AssignVariant(1, "  Alice@Example.COM  ")
	if a != b {
		t.Errorf("normalization broke: %q vs %q", a, b)
	}
}

// TestAssignVariant_approximatelyBalanced is a sanity check that
// the FNV mix produces a near-50/50 split for a non-adversarial
// email set. Not a formal statistical test — just a guard against
// an off-by-one that would allocate everyone to one bucket.
func TestAssignVariant_approximatelyBalanced(t *testing.T) {
	a, b := 0, 0
	for i := 0; i < 1000; i++ {
		email := fmt.Sprintf("user%d@example.com", i)
		switch AssignVariant(99, email) {
		case ExperimentVariantA:
			a++
		case ExperimentVariantB:
			b++
		}
	}
	// Permit 60/40 skew — the test is here to catch broken
	// mixing, not to test uniformity in a statistically precise
	// sense.
	diff := a - b
	if diff < 0 {
		diff = -diff
	}
	if diff > 200 {
		t.Errorf("imbalance too large: A=%d B=%d (diff %d)", a, b, diff)
	}
}

// TestAssignVariant_differsAcrossExperiments guards the design
// requirement that a recipient allocated to A in one experiment
// can land on B in another — otherwise two experiments reading
// off the same email set would correlate by construction.
func TestAssignVariant_differsAcrossExperiments(t *testing.T) {
	flips := 0
	for i := 0; i < 100; i++ {
		email := fmt.Sprintf("user%d@example.com", i)
		if AssignVariant(1, email) != AssignVariant(2, email) {
			flips++
		}
	}
	// On average ~50 flips; refuse pathological zero-flip outcomes.
	if flips < 20 {
		t.Errorf("too few flips across experiments: %d / 100", flips)
	}
}

// TestChiSquare2x2_knownValue locks a hand-computed example so a
// regression in the formula fails loudly. The example is a 2x2
// where the two rates clearly differ:
//
//	variant A: 40 click / 60 not-click (n=100, rate=0.4)
//	variant B: 20 click / 80 not-click (n=100, rate=0.2)
//
// Expected X^2 = 200/21 ≈ 9.5238, p ≈ 0.00202.
func TestChiSquare2x2_knownValue(t *testing.T) {
	r := chiSquare2x2(40, 60, 20, 80)
	if r.DF != 1 {
		t.Errorf("df: got %v, want 1", r.DF)
	}
	if math.Abs(r.Statistic-9.5238) > 0.01 {
		t.Errorf("X^2: got %v, want ~9.5238", r.Statistic)
	}
	if r.PValue > 0.01 || r.PValue < 0 {
		t.Errorf("p-value out of expected band: got %v, want ~0.00202", r.PValue)
	}
	if !r.Significant {
		t.Errorf("should be significant at p<0.05")
	}
}

// TestChiSquare2x2_identicalRatesIsNotSignificant is the comple-
// mentary negative: when the two variants have the same click
// rate, the test must refuse to flag a difference.
func TestChiSquare2x2_identicalRatesIsNotSignificant(t *testing.T) {
	r := chiSquare2x2(30, 70, 30, 70)
	if r.PValue < 0.99 {
		t.Errorf("identical rates p-value: got %v, want very close to 1", r.PValue)
	}
	if r.Significant {
		t.Errorf("identical rates should not be significant")
	}
}

// TestWelchTTest_knownValue uses a textbook example:
//
//	a = {10, 12, 14, 16, 18}, b = {20, 22, 24, 26, 28}
//	means: 14, 24; variances: 10, 10; SE^2 = 2 + 2 = 4
//	t = (14-24)/2 = -5. df Welch-Satterthwaite ≈ 8.
//	|t|=5 with df=8 gives p ≈ 0.00105.
func TestWelchTTest_knownValue(t *testing.T) {
	a := []float64{10, 12, 14, 16, 18}
	b := []float64{20, 22, 24, 26, 28}
	r := welchTTest(a, b)
	if math.Abs(r.Statistic-(-5)) > 0.01 {
		t.Errorf("t: got %v, want -5", r.Statistic)
	}
	if math.Abs(r.DF-8) > 0.5 {
		t.Errorf("df: got %v, want ~8", r.DF)
	}
	if r.PValue > 0.01 || r.PValue < 0 {
		t.Errorf("p-value: got %v, want ~0.00105", r.PValue)
	}
	if !r.Significant {
		t.Errorf("should be significant")
	}
}

// TestWelchTTest_insufficientSample surfaces the "need >=2 per
// sample" branch so a tiny experiment does not silently return
// a bogus p-value.
func TestWelchTTest_insufficientSample(t *testing.T) {
	r := welchTTest([]float64{1}, []float64{2, 3})
	if r.Note == "" {
		t.Errorf("expected explanatory note for undersized sample")
	}
	if r.Significant {
		t.Errorf("undersized sample must not be marked significant")
	}
}

// TestMeanStd anchors the mean/std helper against an independent
// calc. Done separately from the Welch test so a regression in
// the moments is isolated from the p-value plumbing.
func TestMeanStd(t *testing.T) {
	m, sd := meanStd([]float64{2, 4, 4, 4, 5, 5, 7, 9})
	if math.Abs(m-5) > 1e-9 {
		t.Errorf("mean: got %v, want 5", m)
	}
	// Sample SD (Bessel-corrected) = ~2.138
	if math.Abs(sd-2.1380899) > 1e-4 {
		t.Errorf("sd: got %v, want ~2.1381", sd)
	}
}
