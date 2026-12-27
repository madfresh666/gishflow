package models

// attack_prior.go — ATT&CK transition realism check (Enhancement #3).
//
// A chain's steps each carry MITRE ATT&CK technique IDs. The
// sequence those IDs form is the chain's attack path. Real
// intrusions walk mostly one-way through MITRE phases, so a
// synthesized chain that reverses direction is a signal the
// generator picked a sequence no real adversary would run.
//
// This module holds a frozen, inspectable prior table derived from
// MITRE ATT&CK Evaluations and public CTI, and scores a chain by
// averaging those priors over observed step-to-step transitions.
// The check is purely structural: the LLM-based credibility
// scorer in models/ai.go already rates content and context.

import (
	"strings"
)

// AttackPrior is one entry in the realism prior table. Weight is
// in [0, 1]: 1 = commonly observed in real intrusions, 0 =
// known-reversed or known-implausible.
type AttackPrior struct {
	From      string  `json:"from"`
	To        string  `json:"to"`
	Weight    float64 `json:"weight"`
	Rationale string  `json:"rationale"`
}

// realismPriors is the frozen knowledge base. Entries only cover
// the credential-phishing corridor GishFlow actually simulates;
// pairs outside it fall through to the "unknown" verdict.
var realismPriors = []AttackPrior{
	{From: "T1566", To: "T1204", Weight: 0.95, Rationale: "initial-access → user execution"},
	{From: "T1566.001", To: "T1204.002", Weight: 0.9, Rationale: "attachment → user executes file"},
	{From: "T1566.002", To: "T1204.001", Weight: 0.95, Rationale: "link → user clicks link"},
	{From: "T1566.002", To: "T1056.003", Weight: 0.85, Rationale: "link → web portal credential capture"},
	{From: "T1056.003", To: "T1528", Weight: 0.7, Rationale: "web-portal capture → application access token"},
	{From: "T1056.003", To: "T1621", Weight: 0.8, Rationale: "credential capture → MFA request generation"},
	{From: "T1621", To: "T1528", Weight: 0.75, Rationale: "MFA fatigue → access token"},
	{From: "T1566", To: "T1621", Weight: 0.4, Rationale: "unusual without a capture step first"},
	{From: "T1566.002", To: "T1557", Weight: 0.6, Rationale: "link → AiTM interception"},
	{From: "T1557", To: "T1528", Weight: 0.7, Rationale: "AiTM → access token"},

	// Explicitly reversed / implausible — anchor low scores.
	{From: "T1528", To: "T1566", Weight: 0.05, Rationale: "token theft back to initial access (reversed flow)"},
	{From: "T1204", To: "T1566", Weight: 0.05, Rationale: "user execution preceding initial access (reversed)"},
	{From: "T1621", To: "T1566", Weight: 0.1, Rationale: "MFA before any initial access (reversed)"},
}

// defaultUnknownPrior is the neutral weight assigned to a
// transition the table has no opinion on. Slightly below 0.5 so
// unknown-heavy chains score lower than known-and-plausible ones;
// this creates a weak incentive to extend the table rather than
// hide behind unknowns.
const defaultUnknownPrior = 0.45

// TransitionJudgment is one row of the realism receipt.
type TransitionJudgment struct {
	From      string  `json:"from"`
	To        string  `json:"to"`
	Weight    float64 `json:"weight"`
	Verdict   string  `json:"verdict"`
	Rationale string  `json:"rationale,omitempty"`
}

// Verdict labels. These are stable API strings.
const (
	RealismVerdictPlausible   = "plausible"
	RealismVerdictUnusual     = "unusual"
	RealismVerdictImplausible = "implausible"
	RealismVerdictUnknown     = "unknown"
)

// RealismReport is the structured output of ScoreChainRealism. It
// mirrors the CredibilityReport shape so the front-end can render
// both with the same component.
type RealismReport struct {
	Score       int                  `json:"score"`
	Verdict     string               `json:"verdict"`
	Transitions []TransitionJudgment `json:"transitions"`
	UnknownPct  float64              `json:"unknown_pct"`
}

// ScoreChainRealism walks the chain's steps in order, forms every
// (prev, next) technique pair, and averages the prior weights to a
// 0..100 score. A chain with fewer than two technique-bearing
// steps has nothing to score and returns verdict "unknown".
//
// When a step carries multiple techniques, the Cartesian product
// with the next step's techniques is scored. That mirrors how a
// phase can advance along more than one kill-chain branch.
func ScoreChainRealism(chain *AttackChain) *RealismReport {
	r := &RealismReport{Verdict: RealismVerdictUnknown}
	if chain == nil || len(chain.Steps) < 2 {
		return r
	}

	var weights []float64
	var judgments []TransitionJudgment
	unknown := 0
	for i := 0; i < len(chain.Steps)-1; i++ {
		fromTechs := dedupTechniques(chain.Steps[i].Mitre)
		toTechs := dedupTechniques(chain.Steps[i+1].Mitre)
		if len(fromTechs) == 0 || len(toTechs) == 0 {
			continue
		}
		for _, f := range fromTechs {
			for _, t := range toTechs {
				w, rat, found := lookupPrior(f, t)
				if !found {
					unknown++
					w = defaultUnknownPrior
				}
				weights = append(weights, w)
				judgments = append(judgments, TransitionJudgment{
					From:      f,
					To:        t,
					Weight:    w,
					Verdict:   realismVerdictFor(w, found),
					Rationale: rat,
				})
			}
		}
	}

	if len(weights) == 0 {
		return r
	}
	mean := 0.0
	for _, w := range weights {
		mean += w
	}
	mean /= float64(len(weights))
	r.Score = int(mean*100 + 0.5)
	r.Verdict = realismOverallVerdict(r.Score)
	r.Transitions = judgments
	r.UnknownPct = float64(unknown) / float64(len(weights))
	return r
}

// lookupPrior does a linear scan of the frozen table. The table is
// ~dozens of entries, so a map would not pay for itself; the slice
// also keeps the order deterministic for the API dump. Case-folded
// so a user who writes "t1566" still hits.
func lookupPrior(from, to string) (float64, string, bool) {
	f := strings.ToUpper(strings.TrimSpace(from))
	t := strings.ToUpper(strings.TrimSpace(to))
	for _, p := range realismPriors {
		if strings.ToUpper(p.From) == f && strings.ToUpper(p.To) == t {
			return p.Weight, p.Rationale, true
		}
	}
	return 0, "", false
}

// realismVerdictFor classifies a single transition weight. The
// middle band ("unusual") lets a chain be flagged for review
// without outright rejection.
func realismVerdictFor(w float64, found bool) string {
	if !found {
		return RealismVerdictUnknown
	}
	switch {
	case w >= 0.7:
		return RealismVerdictPlausible
	case w >= 0.3:
		return RealismVerdictUnusual
	default:
		return RealismVerdictImplausible
	}
}

// realismOverallVerdict maps a 0..100 score to a chain-level
// verdict. 85 for "plausible" is deliberately strict.
func realismOverallVerdict(score int) string {
	switch {
	case score >= 85:
		return RealismVerdictPlausible
	case score >= 50:
		return RealismVerdictUnusual
	default:
		return RealismVerdictImplausible
	}
}

// dedupTechniques removes duplicates while preserving order.
func dedupTechniques(techs []string) []string {
	if len(techs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(techs))
	out := make([]string, 0, len(techs))
	for _, t := range techs {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		key := strings.ToUpper(t)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, t)
	}
	return out
}

// RealismPriors returns a defensive copy of the prior table for
// API consumers that want to audit the knowledge base.
func RealismPriors() []AttackPrior {
	out := make([]AttackPrior, len(realismPriors))
	copy(out, realismPriors)
	return out
}
