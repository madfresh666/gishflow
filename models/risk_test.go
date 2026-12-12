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
