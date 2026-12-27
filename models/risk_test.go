package models

import (
	"math"
	"testing"
	"time"
)

// TestRecencyWeight verifies the risk decay halves every half-life and clamps
// future timestamps to full weight.
func TestRecencyWeight(t *testing.T) {
	now := time.Now().UTC()
	halfLife := time.Duration(riskHalfLifeDays*24) * time.Hour
	cases := []struct {
		name string
		age  time.Duration
		want float64
	}{
		{"now", 0, 1.0},
		{"one half-life", halfLife, 0.5},
		{"two half-lives", 2 * halfLife, 0.25},
	}
	for _, c := range cases {
		got := recencyWeight(now.Add(-c.age), now)
		if math.Abs(got-c.want) > 0.001 {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	if got := recencyWeight(now.Add(24*time.Hour), now); math.Abs(got-1.0) > 0.001 {
		t.Errorf("future timestamp: got %v, want 1.0", got)
	}
}

// TestResultContribution verifies the per-result risk weighting: worst action,
// mitigated by reporting/training, floored at zero.
func TestResultContribution(t *testing.T) {
	if got := resultContribution(Result{Status: EventDataSubmit}); got != riskSubmit {
		t.Errorf("submit: got %d, want %d", got, riskSubmit)
	}
	mitigated := Result{Status: EventDataSubmit, Reported: true, Trained: true}
	if got := resultContribution(mitigated); got != riskSubmit+riskReport+riskTrained {
		t.Errorf("mitigated submit: got %d, want %d", got, riskSubmit+riskReport+riskTrained)
	}
	floored := Result{Status: EventOpened, Reported: true, Trained: true}
	if got := resultContribution(floored); got != 0 {
		t.Errorf("floored contribution: got %d, want 0", got)
	}
}

// riskChainFixture returns a 4-step linear chain used by the chain risk
// tests: a→b→c→d, with d capturing a password. Step depths are 0,1,2,3.
func riskChainFixture() *AttackChain {
	return &AttackChain{
		Id:      "risktest",
		Version: 1,
		Name:    "risk test chain",
		Steps: []Step{
			{Id: "a", Kind: StepEmailSent, Next: "b"},
			{Id: "b", Kind: StepLinkClicked, Next: "c"},
			{Id: "c", Kind: StepFormShown, Next: "d"},
			{Id: "d", Kind: StepFormSubmitted, Inputs: []Input{
				{Name: "pw", Type: InputPassword, HashOnCapture: true, Required: true},
			}},
		},
	}
}

// TestChainResultContribution_scalesWithDepth proves the chain-weighted
// path grows monotonically with reached step depth: the entry step
// returns riskOpen (equal to the legacy "opened" weight) and the
// terminal step returns the full riskSubmit plus the password bump.
func TestChainResultContribution_scalesWithDepth(t *testing.T) {
	chain := riskChainFixture()
	// Entry step — matches legacy riskOpen.
	s0 := &ChainState{ChainId: chain.Id, CurrentStep: "a"}
	got0 := chainResultContribution(s0, chain, Result{})
	if got0 != riskOpen {
		t.Errorf("entry: got %d, want %d", got0, riskOpen)
	}
	// Mid step — strictly greater than entry, strictly less than terminal.
	s2 := &ChainState{ChainId: chain.Id, CurrentStep: "c"}
	got2 := chainResultContribution(s2, chain, Result{})
	if got2 <= got0 {
		t.Errorf("mid should exceed entry: got %d (entry %d)", got2, got0)
	}
	// Terminal step with password input — full riskSubmit + 5 bump.
	s3 := &ChainState{ChainId: chain.Id, CurrentStep: "d"}
	got3 := chainResultContribution(s3, chain, Result{})
	want3 := riskSubmit + 5
	if got3 != want3 {
		t.Errorf("terminal: got %d, want %d (riskSubmit=%d + sensitive bump)", got3, want3, riskSubmit)
	}
}

// TestChainResultContribution_mitigation keeps parity with the legacy
// path: reporting and training subtract the same amounts.
func TestChainResultContribution_mitigation(t *testing.T) {
	chain := riskChainFixture()
	s := &ChainState{ChainId: chain.Id, CurrentStep: "d"}
	// Reporting the phish should reduce the score by |riskReport|.
	base := chainResultContribution(s, chain, Result{})
	mitigated := chainResultContribution(s, chain, Result{Reported: true, Trained: true})
	want := base + riskReport + riskTrained
	if want < 0 {
		want = 0
	}
	if mitigated != want {
		t.Errorf("mitigated: got %d, want %d (base %d + reduction)", mitigated, want, base)
	}
}

// TestChainResultContribution_unknownStateFallsThrough returns 0 so
// riskContributionFor's switch can fall through to resultContribution
// cleanly; a 0 would otherwise be interpretable as a floored score.
func TestChainResultContribution_unknownStateFallsThrough(t *testing.T) {
	if got := chainResultContribution(nil, nil, Result{}); got != 0 {
		t.Errorf("nil inputs: got %d, want 0", got)
	}
	chain := riskChainFixture()
	// A state pointing at a step the chain no longer has (chain
	// evolved; we must not panic or over-attribute).
	orphan := &ChainState{ChainId: chain.Id, CurrentStep: "zzz-gone"}
	if got := chainResultContribution(orphan, chain, Result{}); got != 0 {
		t.Errorf("orphan state: got %d, want 0", got)
	}
}

// --------------------------------------------------------------------
// BRS 2.0 — new signals (PhishSim-inspired fast-click + MITRE diversity)
// --------------------------------------------------------------------

// TestIsFastClick_classification covers the full truth table of the
// fast-click signal: a click must have both timestamps, a positive
// latency, a latency strictly below the threshold, and an interactive
// status. Missing any one of those must yield false — otherwise legacy
// results (SendDate zero-valued) would silently pollute the signal.
func TestIsFastClick_classification(t *testing.T) {
	now := time.Now().UTC()
	fast := time.Duration((riskFastClickThresholdSeconds - 5) * float64(time.Second))
	slow := time.Duration((riskFastClickThresholdSeconds + 10) * float64(time.Second))
	cases := []struct {
		name string
		r    Result
		want bool
	}{
		{"fast click", Result{Status: EventClicked, SendDate: now.Add(-fast), ModifiedDate: now}, true},
		{"fast submit", Result{Status: EventDataSubmit, SendDate: now.Add(-fast), ModifiedDate: now}, true},
		{"slow click", Result{Status: EventClicked, SendDate: now.Add(-slow), ModifiedDate: now}, false},
		{"opened only", Result{Status: EventOpened, SendDate: now.Add(-fast), ModifiedDate: now}, false},
		{"missing send date", Result{Status: EventClicked, ModifiedDate: now}, false},
		{"missing modified date", Result{Status: EventClicked, SendDate: now.Add(-fast)}, false},
		{"modified before send (clock skew)", Result{Status: EventClicked, SendDate: now, ModifiedDate: now.Add(-fast)}, false},
	}
	for _, c := range cases {
		if got := isFastClick(c.r); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// TestFastClickBonus_capsAndFloor confirms the bump stays bounded —
// a user who mis-clicks in every campaign cannot drive this one signal
// past riskFastClickCap, and a negative fastClicks never underflows.
func TestFastClickBonus_capsAndFloor(t *testing.T) {
	cases := []struct {
		fastClicks int
		want       int
	}{
		{0, 0},
		{1, riskFastClickPointsPerCampaign},
		{riskFastClickCap/riskFastClickPointsPerCampaign + 10, riskFastClickCap},
		{-5, 0},
	}
	for _, c := range cases {
		if got := fastClickBonus(c.fastClicks); got != c.want {
			t.Errorf("fastClickBonus(%d) = %d, want %d", c.fastClicks, got, c.want)
		}
	}
}

// TestMitreDiversityBonus_capsAndFloor mirrors the fast-click cap test.
// A broadly-trained user cannot drive risk below zero via diversity
// alone — the cap preserves an auditable floor on how much "practice"
// is treated as meaningful.
func TestMitreDiversityBonus_capsAndFloor(t *testing.T) {
	cases := []struct {
		unique int
		want   int
	}{
		{0, 0},
		{1, riskMitreBonusPerTechnique},
		{riskMitreBonusCap/riskMitreBonusPerTechnique + 5, riskMitreBonusCap},
		{-3, 0},
	}
	for _, c := range cases {
		if got := mitreDiversityBonus(c.unique); got != c.want {
			t.Errorf("mitreDiversityBonus(%d) = %d, want %d", c.unique, got, c.want)
		}
	}
}

// TestCollectMitreForResults_dedupesAcrossChains confirms the diversity
// counter de-duplicates across chains and skips results whose chain is
// no longer registered (a legacy or renamed chain must not panic or
// over-attribute). Uses resetRegistryForTests to leave shared state
// clean for the rest of the test suite.
func TestCollectMitreForResults_dedupesAcrossChains(t *testing.T) {
	resetRegistryForTests()
	t.Cleanup(resetRegistryForTests)

	chainA := &AttackChain{
		Id:      "brs-chain-a",
		Version: 1,
		Steps: []Step{
			{Id: "x", Kind: StepEmailSent, Next: "y", Mitre: []string{"T1566.002"}},
			{Id: "y", Kind: StepFormSubmitted, Mitre: []string{"T1621"}},
		},
	}
	chainB := &AttackChain{
		Id:      "brs-chain-b",
		Version: 1,
		Steps: []Step{
			{Id: "z", Kind: StepEmailSent, Mitre: []string{"T1566.002", "T1528"}},
		},
	}
	defaultChainRegistry.mu.Lock()
	defaultChainRegistry.chains[chainA.Id] = chainA
	defaultChainRegistry.chains[chainB.Id] = chainB
	defaultChainRegistry.mu.Unlock()

	results := []Result{{Id: 1}, {Id: 2}, {Id: 3}}
	stateByResult := map[int64]*ChainState{
		1: {ResultId: 1, ChainId: chainA.Id},
		2: {ResultId: 2, ChainId: chainB.Id},
		3: {ResultId: 3, ChainId: "chain-that-was-deleted"}, // must not panic
	}

	got := collectMitreForResults(results, stateByResult)
	want := []string{"T1528", "T1566.002", "T1621"} // de-duped + sorted
	if len(got) != len(want) {
		t.Fatalf("len got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("index %d: got %q, want %q", i, got[i], want[i])
		}
	}
}

// TestCollectMitreForResults_noChainStateReturnsEmpty confirms the
// legacy path contributes nothing to the diversity counter — a single-
// step campaign has no ChainState so its MITRE tags, if any existed,
// are invisible to this signal. This is by design: diversity rewards
// reaching chain-based simulations, not just receiving email.
func TestCollectMitreForResults_noChainStateReturnsEmpty(t *testing.T) {
	results := []Result{{Id: 1}, {Id: 2}}
	got := collectMitreForResults(results, map[int64]*ChainState{})
	if len(got) != 0 {
		t.Errorf("legacy results: got %v, want empty", got)
	}
}
