package models

// ade_recommend.go — the Chain Selector of the Adaptive Difficulty
// Engine (Enhancement #2, Phase D).
//
// RecommendChain walks: profile → first matching rule → chains that
// pass the rule's select filter → one deterministic pick. The whole
// decision trail travels back in the Recommendation struct so the
// admin UI (and later, the thesis evaluation) can show exactly WHY a
// chain was recommended. That receipt is the hard requirement that
// separates this approach from the RL-based adaptive simulators in
// the related work.

import (
	"errors"
	"sort"
	"strings"
)

// ErrNoActivePolicy signals the caller forgot to SetActivePolicy — a
// hard error rather than a silent "no recommendation" so operators
// cannot deploy ADE without noticing the misconfiguration.
var ErrNoActivePolicy = errors.New("ade: no active policy — call SetActivePolicy first")

// ChainCandidateVerdict is the per-chain decision kept in the
// Recommendation.Considered list. A chain that survived every filter
// has Accepted=true; otherwise Reason spells out exactly which rule
// field rejected it, so a reviewer can audit coverage.
type ChainCandidateVerdict struct {
	ChainId  string `json:"chain_id"`
	Accepted bool   `json:"accepted"`
	Reason   string `json:"reason,omitempty"`
}

// Recommendation is what RecommendChain returns. The Chain field is
// the id the caller should deploy (empty when no chain matched the
// rule's select filter); Considered carries the per-chain audit of
// every candidate so the UI can render a "why not X?" explanation.
//
// ConsentLevel is the effective consent level the engine honoured
// when filtering — "none" blocks everything, "standard" blocks hard
// chains. Surfacing it on the receipt means an operator can audit
// WHY a hard chain was rejected (the chain itself was fine; consent
// wasn't there).
type Recommendation struct {
	Chain        string                  `json:"chain,omitempty"`
	MatchedRule  string                  `json:"matched_rule,omitempty"`
	ConsentLevel string                  `json:"consent_level"`
	Profile      UserProfile             `json:"profile"`
	Considered   []ChainCandidateVerdict `json:"considered"`
}

// RecommendChain is the public entry point. Loads the live profile
// for (uid, email), finds the first matching rule in the active
// policy, filters the chain registry by that rule's select block,
// and picks a chain deterministically (lowest id among survivors) so
// repeat calls produce the same result — ADE is NOT a randomizer,
// variety belongs in the Chain Mutator (Enhancement #4).
func RecommendChain(uid int64, email string) (*Recommendation, error) {
	policy := GetActivePolicy()
	if policy == nil {
		return nil, ErrNoActivePolicy
	}
	profile, err := BuildUserProfile(uid, email)
	if err != nil {
		return nil, err
	}
	consent := EffectiveConsentLevel(uid, email)
	rec := &Recommendation{Profile: profile, ConsentLevel: consent, Considered: []ChainCandidateVerdict{}}
	if consent == ConsentLevelNone {
		// Short-circuit: the recipient has explicitly withdrawn
		// participation. We still return the profile so the UI can
		// show it; the matched rule and chain are blank so the admin
		// cannot accidentally launch.
		return rec, nil
	}
	rule := policy.FirstMatchingRule(profile)
	if rule == nil {
		// No rule matched. The thesis's example policy ends in a
		// catch-all so this path is only reachable with a malformed
		// policy; we return an empty recommendation rather than an
		// error so the admin UI can still render the profile.
		return rec, nil
	}
	rec.MatchedRule = rule.Name

	// Iterate chain registry in stable order for a deterministic
	// audit trail — same inputs ⇒ same Considered slice.
	ids := ListChainIds()
	sort.Strings(ids)
	var winnerId string
	for _, id := range ids {
		chain := GetChain(id)
		if chain == nil {
			continue
		}
		accept, reason := chainMatchesSelect(chain, rule.Select, profile)
		// Consent gate — a chain that otherwise passes the select
		// filter still gets rejected if the recipient's consent level
		// does not cover its difficulty. We check difficulty of the
		// chain (not the select filter) because a chain the operator
		// classified as medium stays medium even under a hard rule.
		if accept {
			d := chainDifficulty(chain)
			if !ConsentAllows(consent, d) {
				accept = false
				reason = "consent_insufficient:" + d
			}
		}
		rec.Considered = append(rec.Considered, ChainCandidateVerdict{
			ChainId:  id,
			Accepted: accept,
			Reason:   reason,
		})
		if accept && winnerId == "" {
			winnerId = id
		}
	}
	rec.Chain = winnerId
	return rec, nil
}

// chainMatchesSelect runs a chain through a rule's select filter.
// Returns (true, "") when the chain is acceptable; (false, reason)
// when some predicate rejected it. Reasons are short slugs so the
// admin UI can colour-code without parsing free text.
func chainMatchesSelect(chain *AttackChain, sel PolicySelect, profile UserProfile) (bool, string) {
	if chain == nil {
		return false, "chain_nil"
	}
	if sel.MaxSteps > 0 && len(chain.Steps) > sel.MaxSteps {
		return false, "steps_over_cap"
	}
	chainMitre := chain.MitreTechniques()
	// MitreIncludes: every requested technique must appear in the
	// chain. An empty list skips the check.
	if len(sel.MitreIncludes) > 0 {
		for _, want := range sel.MitreIncludes {
			if !contains(chainMitre, want) {
				return false, "mitre_missing:" + want
			}
		}
	}
	// MitreExcludes: no banned technique may appear.
	if len(sel.MitreExcludes) > 0 {
		for _, bad := range sel.MitreExcludes {
			if contains(chainMitre, bad) {
				return false, "mitre_excluded:" + bad
			}
		}
	}
	// MitreNovelOnly: every chain technique must be new to this
	// profile — the signal that "the user has already seen this,
	// pick a different one" that drives the diversity bonus in
	// Enhancement #1.
	if sel.MitreNovelOnly {
		for _, t := range chainMitre {
			if contains(profile.MitreCoverage, t) {
				return false, "mitre_already_seen:" + t
			}
		}
	}
	if sel.Difficulty != "" {
		d := chainDifficulty(chain)
		if !strings.EqualFold(d, sel.Difficulty) {
			return false, "difficulty_mismatch:" + d
		}
	}
	if sel.RequireQuizStep {
		found := false
		for _, s := range chain.Steps {
			if s.Quiz != nil {
				found = true
				break
			}
		}
		if !found {
			return false, "quiz_step_missing"
		}
	}
	return true, ""
}

// chainDifficulty maps a chain to one of easy/medium/hard. Based on
// the number of sensitive-input steps the chain captures: 0 = easy,
// 1 = medium, 2+ = hard. Independent of `kind` so a redesign of the
// step vocabulary does not silently reclassify every chain.
func chainDifficulty(chain *AttackChain) string {
	sensitive := 0
	for _, s := range chain.Steps {
		for _, in := range s.Inputs {
			if in.Type == InputPassword || in.Type == InputOTP {
				sensitive++
				break
			}
		}
	}
	switch {
	case sensitive >= 2:
		return DifficultyHard
	case sensitive == 1:
		return DifficultyMedium
	default:
		return DifficultyEasy
	}
}

// contains is a tiny string-in-slice helper (no stdlib equivalent at
// Go 1.21 without importing slices). Kept unexported to avoid
// accidentally becoming a public utility.
func contains(haystack []string, needle string) bool {
	for _, h := range haystack {
		if h == needle {
			return true
		}
	}
	return false
}
