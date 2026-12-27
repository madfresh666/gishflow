package models

import (
	"math"
	"testing"
)

// replay_test.go — guards the synthetic-data harness used by the
// thesis evaluation section. Determinism and rate fidelity are
// the two claims that matter here; anything else is observable
// at the call site.

// TestGenerateReplayResults_deterministic anchors the "same seed
// → same fleet" claim. A thesis reader printing the seed in a
// paper must be able to reproduce the exact rows.
func TestGenerateReplayResults_deterministic(t *testing.T) {
	cfg := ReplayConfig{Seed: 42, Recipients: 50}
	a, err := GenerateReplayResults(cfg)
	if err != nil {
		t.Fatalf("gen a: %v", err)
	}
	b, err := GenerateReplayResults(cfg)
	if err != nil {
		t.Fatalf("gen b: %v", err)
	}
	if len(a) != len(b) {
		t.Fatalf("len differs: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].Status != b[i].Status || a[i].Email != b[i].Email {
			t.Errorf("row %d differs: %+v vs %+v", i, a[i], b[i])
		}
	}
}

// TestGenerateReplayResults_hitsTargetRates confirms the empirical
// click rate converges to the configured target within a loose
// tolerance for a large sample. If the sampler's logic inverted,
// a "click rate 0.25" config would produce 0.75 and this test
// would catch it.
func TestGenerateReplayResults_hitsTargetRates(t *testing.T) {
	cfg := ReplayConfig{
		Seed:       1,
		Recipients: 5000,
		ClickRate:  0.3,
		SubmitRate: 0.5,
		ReportRate: 0.1,
		TrainRate:  0.6,
	}
	results, err := GenerateReplayResults(cfg)
	if err != nil {
		t.Fatalf("gen: %v", err)
	}
	summary := SummarizeReplay(results)
	if math.Abs(summary.ClickRateObs-0.3) > 0.03 {
		t.Errorf("click rate: got %v, want 0.3 ± 0.03", summary.ClickRateObs)
	}
	if math.Abs(summary.SubmitRateObs-0.5) > 0.05 {
		t.Errorf("submit rate: got %v, want 0.5 ± 0.05", summary.SubmitRateObs)
	}
	if math.Abs(summary.ReportRateObs-0.1) > 0.02 {
		t.Errorf("report rate: got %v, want 0.1 ± 0.02", summary.ReportRateObs)
	}
	if math.Abs(summary.TrainRateObs-0.6) > 0.03 {
		t.Errorf("train rate: got %v, want 0.6 ± 0.03", summary.TrainRateObs)
	}
}

// TestGenerateReplayResults_refusesHugeN guards the explicit cap
// against accidentally seeding a run with Recipients=1e9, which
// would exhaust memory.
func TestGenerateReplayResults_refusesHugeN(t *testing.T) {
	_, err := GenerateReplayResults(ReplayConfig{Recipients: 1_000_000})
	if err == nil {
		t.Errorf("expected refusal for 1e6 recipients")
	}
}

// TestReplayConfig_NormalizeAppliesDefaults anchors the behaviour
// the thesis evaluation section depends on: a programmatically
// built config with zero fields produces a sensible fleet rather
// than silently emitting 0 rows.
func TestReplayConfig_NormalizeAppliesDefaults(t *testing.T) {
	c := ReplayConfig{}
	c.Normalize()
	if c.Recipients != defaultReplayRecipients {
		t.Errorf("recipients: got %d, want %d", c.Recipients, defaultReplayRecipients)
	}
	if c.ClickRate <= 0 || c.ClickRate > 1 {
		t.Errorf("click rate default out of band: %v", c.ClickRate)
	}
	if c.StartAt.IsZero() {
		t.Errorf("start_at remained zero after Normalize")
	}
}
