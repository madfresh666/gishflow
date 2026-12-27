package models

import (
	"math"
	"testing"
)

// risk_forecast_test.go — pure-math tests for the Holt kernels.
// The DB-bound path (ForecastRisk) is covered by the integration
// suite; a regression in the math lands here first.

// TestRunHolt_constantSeriesStaysConstant locks the trivial case:
// a flat series must produce zero trend regardless of (alpha,
// beta). If this drifts, every "no change expected" projection
// silently gains a bogus slope.
func TestRunHolt_constantSeriesStaysConstant(t *testing.T) {
	series := []float64{30, 30, 30, 30, 30, 30}
	level, trend := runHolt(series, 0.3, 0.1)
	if math.Abs(level-30) > 1e-6 {
		t.Errorf("level: got %v, want 30", level)
	}
	if math.Abs(trend) > 1e-6 {
		t.Errorf("trend: got %v, want 0", trend)
	}
}

// TestRunHolt_linearTrendIsLearned uses a pure linear series with
// slope +5/step. With alpha and beta non-zero, Holt should
// converge to level near the last value and trend near +5.
func TestRunHolt_linearTrendIsLearned(t *testing.T) {
	series := []float64{10, 15, 20, 25, 30, 35, 40, 45}
	level, trend := runHolt(series, 0.5, 0.5)
	if math.Abs(level-45) > 0.1 {
		t.Errorf("level: got %v, want ~45 (last value)", level)
	}
	if math.Abs(trend-5) > 0.5 {
		t.Errorf("trend: got %v, want ~5 per step", trend)
	}
}

// TestRunHolt_degenerateInputs guards the zero/one-value paths.
// ForecastRisk short-circuits at <3 points, but the kernel is
// exported through the test surface so it needs its own guard.
func TestRunHolt_degenerateInputs(t *testing.T) {
	l, tr := runHolt(nil, 0.3, 0.1)
	if l != 0 || tr != 0 {
		t.Errorf("empty input: got (%v, %v), want (0, 0)", l, tr)
	}
	l, tr = runHolt([]float64{42}, 0.3, 0.1)
	if l != 42 || tr != 0 {
		t.Errorf("single-element: got (%v, %v), want (42, 0)", l, tr)
	}
}

// TestFitHolt_picksReasonableParams checks the grid-search
// actually narrows in on reasonable (alpha, beta) for a known
// trending series. We do not assert the exact pair — the grid is
// coarse — only that SSE improved over a naive fit.
func TestFitHolt_picksReasonableParams(t *testing.T) {
	series := []float64{10, 12, 15, 19, 24, 30, 37}
	alpha, beta, sse := fitHolt(series)
	if alpha <= 0 || alpha >= 1 {
		t.Errorf("alpha out of (0,1): %v", alpha)
	}
	if beta <= 0 || beta >= 1 {
		t.Errorf("beta out of (0,1): %v", beta)
	}
	// Compare to a bad default — the grid search must be at least
	// as good as (0.1, 0.1).
	bad := holtSSE(series, 0.1, 0.1)
	if sse > bad+1e-6 {
		t.Errorf("fit did not improve SSE: got %v, naive %v", sse, bad)
	}
}

// TestClampInt covers the tiny helper used in the projection
// path. Boundary-value test anchors the inclusivity.
func TestClampInt(t *testing.T) {
	cases := []struct {
		v, lo, hi, want int
	}{
		{50, 0, 100, 50},
		{-5, 0, 100, 0},
		{150, 0, 100, 100},
		{100, 0, 100, 100},
		{0, 0, 100, 0},
	}
	for _, c := range cases {
		if got := clampInt(c.v, c.lo, c.hi); got != c.want {
			t.Errorf("clamp(%d, %d, %d) = %d, want %d", c.v, c.lo, c.hi, got, c.want)
		}
	}
}
