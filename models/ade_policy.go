package models

// ade_policy.go — the Policy Engine of the Adaptive Difficulty Engine
// (Enhancement #2, Phase D).
//
// The Policy Engine is a strictly rule-ordered matcher: it walks the
// rules top-down and the first one whose predicate is satisfied by
// the UserProfile wins. There is no probabilistic blending — ADE's
// value proposition over CyberSense AI is that every decision is
// auditable, and probabilistic blending would make decisions hard
// to explain under IRB review.
//
// Rules are loaded from a JSON file at startup. The file is a plain
// document the admin can diff in git, which is the reproducibility
// story the thesis wants.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/ioutil"
	"strings"
	"sync"
)

// Difficulty bands used by both the match side (filter which rules
// apply) and the select side (filter which chains satisfy the rule).
// Kept as a short closed set so the parser can reject typos like
// "harder" at load time rather than silently never matching.
const (
	DifficultyEasy   = "easy"
	DifficultyMedium = "medium"
	DifficultyHard   = "hard"
)

var validDifficulties = map[string]bool{
	DifficultyEasy:   true,
	DifficultyMedium: true,
	DifficultyHard:   true,
}

// PolicyMatch is the predicate side of a rule. Every field is
// optional and uses nil-pointer-means-absent semantics for the
// bounded numeric fields — "campaigns_max": 0 is NOT the same as
// "no cap", because the fresh-user rule needs to express "campaigns
// must be exactly zero". Using pointers for the Min/Max/Accuracy
// fields keeps the JSON parse faithful to admin intent without
// introducing a sentinel value anyone has to remember.
type PolicyMatch struct {
	Tier             string   `json:"tier,omitempty"`              // exact string, compared case-insensitively
	TierIn           []string `json:"tier_in,omitempty"`           // OR over tiers
	CampaignsMin     *int     `json:"campaigns_min,omitempty"`     // inclusive lower bound when non-nil
	CampaignsMax     *int     `json:"campaigns_max,omitempty"`     // inclusive upper bound when non-nil
	RiskScoreMin     *int     `json:"risk_score_min,omitempty"`    // inclusive lower bound
	RiskScoreMax     *int     `json:"risk_score_max,omitempty"`    // inclusive upper bound
	QuizAccuracyMax  *float64 `json:"quiz_accuracy_max,omitempty"` // inclusive upper bound; a profile with zero answers never satisfies this
	LastDropStep     string   `json:"last_drop_step,omitempty"`
	HasBadge         string   `json:"has_badge,omitempty"`
	MitreCoverageMax *int     `json:"mitre_coverage_max,omitempty"` // inclusive upper bound on unique techniques seen
}

// PolicySelect is the action side of a rule. It describes WHICH chains
// are acceptable for the profile that matched. The chain selector
// (ade_recommend.go) runs every available chain through this filter
// and picks one at random from the survivors.
type PolicySelect struct {
	Difficulty      string   `json:"difficulty,omitempty"`
	MitreIncludes   []string `json:"mitre_includes,omitempty"`   // chain's MITRE set must include every one
	MitreExcludes   []string `json:"mitre_excludes,omitempty"`   // chain must include NONE of these
	MitreNovelOnly  bool     `json:"mitre_novel_only,omitempty"` // every chain MITRE must be absent from UserProfile.MitreCoverage
	MaxSteps        int      `json:"max_steps,omitempty"`        // 0 means "no cap"
	RequireQuizStep bool     `json:"require_quiz_step,omitempty"`
}

// PolicyRule is one named rule. Name is required so the decision
// receipt (ade_recommend.go) can state which rule drove the choice.
type PolicyRule struct {
	Name   string       `json:"name"`
	Match  PolicyMatch  `json:"match"`
	Select PolicySelect `json:"select"`
}

// Policy is the full document loaded from disk. Version pins the
// schema shape so a future redesign can reject an old file loudly
// instead of silently misinterpreting it.
type Policy struct {
	Version int          `json:"version"`
	Rules   []PolicyRule `json:"rules"`
}

// Validate enforces the rules the loader must guarantee before the
// Policy enters the registry — every rule is named, every difficulty
// is a known constant, and there is at least one rule (a policy with
// zero rules can never recommend anything).
func (p *Policy) Validate() error {
	if p.Version != 1 {
		return fmt.Errorf("policy: unsupported version %d (want 1)", p.Version)
	}
	if len(p.Rules) == 0 {
		return errors.New("policy: must contain at least one rule")
	}
	seen := map[string]bool{}
	for i, r := range p.Rules {
		if strings.TrimSpace(r.Name) == "" {
			return fmt.Errorf("policy: rule %d has empty name", i)
		}
		if seen[r.Name] {
			return fmt.Errorf("policy: duplicate rule name %q", r.Name)
		}
		seen[r.Name] = true
		if d := r.Select.Difficulty; d != "" && !validDifficulties[d] {
			return fmt.Errorf("policy: rule %q has unknown difficulty %q", r.Name, d)
		}
		if r.Match.Tier != "" && !isKnownTierLabel(r.Match.Tier) {
			return fmt.Errorf("policy: rule %q matches on unknown tier %q", r.Name, r.Match.Tier)
		}
		for _, t := range r.Match.TierIn {
			if !isKnownTierLabel(t) {
				return fmt.Errorf("policy: rule %q tier_in contains unknown tier %q", r.Name, t)
			}
		}
	}
	return nil
}

// isKnownTierLabel accepts the three live tier labels (Low/Medium/
// High) plus "Unknown" so a rule can target recipients the profile
// builder has not scored yet.
func isKnownTierLabel(t string) bool {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "low", "medium", "high", "unknown":
		return true
	}
	return false
}

// ParsePolicyJSON reads and validates a policy from JSON bytes. Used
// by both the file loader below and by unit tests that want to
// exercise the matcher without touching disk.
func ParsePolicyJSON(b []byte) (*Policy, error) {
	var p Policy
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("policy: decode: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// LoadPolicyFile reads and validates a policy file. The returned
// policy is NOT registered — callers that want to make it the
// active policy must call SetActivePolicy.
func LoadPolicyFile(path string) (*Policy, error) {
	b, err := ioutil.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: read %s: %w", path, err)
	}
	return ParsePolicyJSON(b)
}

// Matches reports whether the given rule's Match predicate fires on
// the profile. The default is "match" — a rule with an empty Match
// block matches every profile, which is how the catch-all rule at
// the end of a policy is written.
func (r *PolicyRule) Matches(p UserProfile) bool {
	m := r.Match
	tierLower := strings.ToLower(strings.TrimSpace(p.Tier))

	if m.Tier != "" && strings.ToLower(strings.TrimSpace(m.Tier)) != tierLower {
		return false
	}
	if len(m.TierIn) > 0 {
		hit := false
		for _, t := range m.TierIn {
			if strings.ToLower(strings.TrimSpace(t)) == tierLower {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	if m.CampaignsMin != nil && p.Campaigns < *m.CampaignsMin {
		return false
	}
	if m.CampaignsMax != nil && p.Campaigns > *m.CampaignsMax {
		return false
	}
	if m.RiskScoreMin != nil && p.RiskScore < *m.RiskScoreMin {
		return false
	}
	if m.RiskScoreMax != nil && p.RiskScore > *m.RiskScoreMax {
		return false
	}
	// QuizAccuracyMax: a profile with zero quiz answers cannot
	// satisfy a quiz-accuracy predicate — we treat that as "does not
	// match" so the rule never fires on a default zero. The rule
	// author who wanted to catch no-quiz-yet users should write a
	// different predicate (e.g. quiz_answered equals 0, which the
	// matcher could grow later).
	if m.QuizAccuracyMax != nil {
		if p.QuizAnswered == 0 {
			return false
		}
		if p.QuizAccuracy > *m.QuizAccuracyMax {
			return false
		}
	}
	if m.LastDropStep != "" && !strings.EqualFold(m.LastDropStep, p.LastDropStep) {
		return false
	}
	if m.HasBadge != "" && !strings.EqualFold(m.HasBadge, p.CurrentBadge) {
		return false
	}
	if m.MitreCoverageMax != nil && len(p.MitreCoverage) > *m.MitreCoverageMax {
		return false
	}
	return true
}

// FirstMatchingRule walks the rules in order and returns the first
// rule whose Match predicate fires, or nil when none match.
func (p *Policy) FirstMatchingRule(profile UserProfile) *PolicyRule {
	for i := range p.Rules {
		if p.Rules[i].Matches(profile) {
			return &p.Rules[i]
		}
	}
	return nil
}

// --------------------------------------------------------------------
// Active policy registry — exactly one Policy is "live" at a time.
// --------------------------------------------------------------------

var activePolicyMu sync.RWMutex
var activePolicy *Policy

// SetActivePolicy swaps in a new live policy atomically. A caller
// that passes a validated policy shadows the previous one; passing
// nil clears the registry (ADE then returns no recommendation).
func SetActivePolicy(p *Policy) {
	activePolicyMu.Lock()
	defer activePolicyMu.Unlock()
	activePolicy = p
}

// GetActivePolicy returns the live policy, or nil when none has been
// loaded yet. Callers that need to render the current policy in the
// admin UI should copy it under the returned pointer's lifetime.
func GetActivePolicy() *Policy {
	activePolicyMu.RLock()
	defer activePolicyMu.RUnlock()
	return activePolicy
}
