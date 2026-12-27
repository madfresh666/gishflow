package models

import (
	"math"
	"strings"
	"testing"
)

// attack_prior_test.go — tests for the ATT&CK realism scorer.

// realismTestChain is a tiny helper to assemble a chain from an
// in-order list of technique slices, one per step. It keeps the
// test bodies focused on which transitions we expect to score.
func realismTestChain(stepTechs ...[]string) *AttackChain {
	c := &AttackChain{Id: "t", Version: 1, Name: "t"}
	for i, techs := range stepTechs {
		c.Steps = append(c.Steps, Step{
			Id:    "s" + string(rune('a'+i)),
			Kind:  StepEmailSent,
			Mitre: techs,
		})
	}
	return c
}

// TestScoreChainRealism_plausiblePath anchors the happy case: the
// canonical link → capture → MFA path should score high and carry
// the "plausible" verdict.
func TestScoreChainRealism_plausiblePath(t *testing.T) {
	c := realismTestChain(
		[]string{"T1566.002"},
		[]string{"T1056.003"},
		[]string{"T1621"},
		[]string{"T1528"},
	)
	r := ScoreChainRealism(c)
	if r.Score < 70 {
		t.Errorf("canonical path score: got %d, want >= 70", r.Score)
	}
	if r.Verdict != RealismVerdictPlausible && r.Verdict != RealismVerdictUnusual {
		t.Errorf("verdict: got %q, want plausible or unusual", r.Verdict)
	}
	if r.UnknownPct != 0 {
		t.Errorf("unknown pct: got %v, want 0 (all pairs covered)", r.UnknownPct)
	}
}

// TestScoreChainRealism_reversedPath locks in the structural check:
// walking the canonical path backward must land in the implausible
// band, even though each individual technique is valid.
func TestScoreChainRealism_reversedPath(t *testing.T) {
	c := realismTestChain(
		[]string{"T1528"},
		[]string{"T1566"},
	)
	r := ScoreChainRealism(c)
	if r.Score >= 50 {
		t.Errorf("reversed path score: got %d, want < 50", r.Score)
	}
	if r.Verdict != RealismVerdictImplausible {
		t.Errorf("verdict: got %q, want implausible", r.Verdict)
	}
}

// TestScoreChainRealism_unknownTransitions covers the fall-through
// branch: a chain that uses techniques the table does not know
// should return a middling score and surface unknown_pct.
func TestScoreChainRealism_unknownTransitions(t *testing.T) {
	c := realismTestChain(
		[]string{"T9999"},
		[]string{"T8888"},
	)
	r := ScoreChainRealism(c)
	if r.UnknownPct != 1.0 {
		t.Errorf("unknown pct: got %v, want 1.0", r.UnknownPct)
	}
	// All-unknown score equals defaultUnknownPrior * 100 rounded.
	// (Computed at runtime so Go's strict constant-conversion rules
	// do not reject 45.5 → 45 at compile time.)
	unknownWeight := defaultUnknownPrior
	want := int(math.Round(unknownWeight * 100))
	if r.Score != want {
		t.Errorf("all-unknown score: got %d, want %d", r.Score, want)
	}
	if len(r.Transitions) != 1 {
		t.Fatalf("transitions: got %d, want 1", len(r.Transitions))
	}
	if r.Transitions[0].Verdict != RealismVerdictUnknown {
		t.Errorf("per-transition verdict: got %q, want unknown", r.Transitions[0].Verdict)
	}
}

// TestScoreChainRealism_cartesian ensures a step carrying two
// techniques is scored against the next step's techniques
// pairwise. This matters because an admin might legitimately tag
// a single step with both a parent and sub-technique.
func TestScoreChainRealism_cartesian(t *testing.T) {
	c := realismTestChain(
		[]string{"T1566", "T1566.002"},
		[]string{"T1204"},
	)
	r := ScoreChainRealism(c)
	// Two pairs: (T1566→T1204) and (T1566.002→T1204). The second
	// is not in the prior (only T1566.002→T1204.001 is), so it
	// falls through to unknown.
	if len(r.Transitions) != 2 {
		t.Fatalf("transitions: got %d, want 2", len(r.Transitions))
	}
	// One should be plausible, one unknown.
	var plaus, unk int
	for _, j := range r.Transitions {
		switch j.Verdict {
		case RealismVerdictPlausible:
			plaus++
		case RealismVerdictUnknown:
			unk++
		}
	}
	if plaus != 1 || unk != 1 {
		t.Errorf("verdict mix: got plausible=%d unknown=%d, want 1/1", plaus, unk)
	}
}

// TestScoreChainRealism_emptyAndShort guards the degenerate cases:
// a nil chain, a one-step chain, and a chain whose steps have no
// techniques all return verdict unknown with no transitions.
func TestScoreChainRealism_emptyAndShort(t *testing.T) {
	cases := map[string]*AttackChain{
		"nil":    nil,
		"empty":  {Id: "x", Version: 1},
		"single": realismTestChain([]string{"T1566"}),
		"no techs": realismTestChain(
			[]string{},
			[]string{},
		),
	}
	for name, c := range cases {
		r := ScoreChainRealism(c)
		if r.Verdict != RealismVerdictUnknown {
			t.Errorf("%s: verdict = %q, want unknown", name, r.Verdict)
		}
		if len(r.Transitions) != 0 {
			t.Errorf("%s: %d transitions, want 0", name, len(r.Transitions))
		}
	}
}

// TestLookupPrior_caseFold confirms the lookup is case-insensitive
// and strips whitespace — a user pasting "t1566 " instead of
// "T1566" still finds the entry.
func TestLookupPrior_caseFold(t *testing.T) {
	w, _, ok := lookupPrior(" t1566 ", "t1204")
	if !ok {
		t.Fatal("expected to find T1566→T1204")
	}
	if w < 0.9 {
		t.Errorf("weight: got %v, want >= 0.9", w)
	}
}

// TestFormatRealismFeedback_surfacesWorstTransitions guards the
// retry-prompt the realism feedback loop sends back to the model.
// The string MUST (a) include the overall score, (b) highlight the
// lowest-weighted transition, and (c) be bounded in length so the
// model does not drown in detail. Regressions here silently
// degrade the feedback loop's effectiveness.
func TestFormatRealismFeedback_surfacesWorstTransitions(t *testing.T) {
	r := &RealismReport{
		Score:   20,
		Verdict: RealismVerdictImplausible,
		Transitions: []TransitionJudgment{
			{From: "T1566", To: "T1204", Weight: 0.95, Verdict: RealismVerdictPlausible, Rationale: "ok"},
			{From: "T1528", To: "T1566", Weight: 0.05, Verdict: RealismVerdictImplausible, Rationale: "reversed"},
			{From: "T1204", To: "T1566", Weight: 0.05, Verdict: RealismVerdictImplausible, Rationale: "also reversed"},
		},
	}
	msg := formatRealismFeedback(r)
	if !strings.Contains(msg, "realism score 20") {
		t.Errorf("missing score: %q", msg)
	}
	if !strings.Contains(msg, "T1528 → T1566") {
		t.Errorf("worst transition not called out: %q", msg)
	}
	// Second-worst should also appear (we surface the top two).
	if !strings.Contains(msg, "T1204 → T1566") {
		t.Errorf("second-worst transition missing: %q", msg)
	}
	// The plausible one should NOT appear — feedback must focus
	// the model on what to fix.
	if strings.Contains(msg, "T1566 → T1204") {
		t.Errorf("feedback leaked a plausible transition into the retry prompt: %q", msg)
	}
}

// TestFormatRealismFeedback_degenerate anchors the edge case: an
// empty transitions slice falls back to a single-line verdict
// summary so the model still gets some signal.
func TestFormatRealismFeedback_degenerate(t *testing.T) {
	r := &RealismReport{Score: 0, Verdict: RealismVerdictUnknown}
	msg := formatRealismFeedback(r)
	if !strings.Contains(msg, "realism score 0") {
		t.Errorf("degenerate case: got %q", msg)
	}
}

// TestRealismVerdictFor_bands locks the thresholds. Boundary
// values are checked so a drift in verdictFor (e.g. flipping >= to
// >) fails here before it misleads an admin.
func TestRealismVerdictFor_bands(t *testing.T) {
	cases := []struct {
		w     float64
		found bool
		want  string
	}{
		{0.95, true, RealismVerdictPlausible},
		{0.7, true, RealismVerdictPlausible},
		{0.69, true, RealismVerdictUnusual},
		{0.3, true, RealismVerdictUnusual},
		{0.29, true, RealismVerdictImplausible},
		{0.05, true, RealismVerdictImplausible},
		{0.9, false, RealismVerdictUnknown}, // not-found always wins
	}
	for _, c := range cases {
		if got := realismVerdictFor(c.w, c.found); got != c.want {
			t.Errorf("verdictFor(%v, %v) = %q, want %q", c.w, c.found, got, c.want)
		}
	}
}
