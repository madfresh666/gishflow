package models

// ade_test.go — pure-logic tests for the Adaptive Difficulty Engine.
// The policy loader, matcher, and chain selector are all DB-free so
// these tests run in-process without a fixture database. The
// end-to-end wiring (BuildUserProfile → RecommendChain) is exercised
// via the API path; this file focuses on the three isolatable units
// the rest of the engine composes on.

import (
	"strings"
	"testing"
)

// intPtr / f64Ptr are tiny helpers because Go has no builtin way to
// take the address of a literal. Kept unexported — only the tests
// hand-build policies, production loads them from JSON.
func intPtr(v int) *int         { return &v }
func f64Ptr(v float64) *float64 { return &v }

// adeTestPolicy returns a reusable policy that exercises every
// significant predicate in the matcher. The rules are ordered
// highest-priority first so FirstMatchingRule semantics can be
// tested without surprise.
func adeTestPolicy() *Policy {
	return &Policy{
		Version: 1,
		Rules: []PolicyRule{
			{
				Name:   "fresh",
				Match:  PolicyMatch{CampaignsMax: intPtr(0)},
				Select: PolicySelect{Difficulty: DifficultyEasy},
			},
			{
				Name:   "struggling-high",
				Match:  PolicyMatch{Tier: "High", QuizAccuracyMax: f64Ptr(0.5)},
				Select: PolicySelect{Difficulty: DifficultyEasy, RequireQuizStep: true},
			},
			{
				Name:   "high",
				Match:  PolicyMatch{Tier: "High"},
				Select: PolicySelect{Difficulty: DifficultyHard, MitreIncludes: []string{"T1528"}},
			},
			{
				Name:   "default",
				Match:  PolicyMatch{},
				Select: PolicySelect{Difficulty: DifficultyMedium},
			},
		},
	}
}

// TestPolicy_Validate_rejectsMalformed anchors the loader's refusal
// to accept a policy the matcher cannot run safely: unknown version,
// empty rules, duplicate names, unknown difficulty, unknown tier.
// A single missing branch here would let a typo silently disable a
// rule in production.
func TestPolicy_Validate_rejectsMalformed(t *testing.T) {
	cases := map[string]Policy{
		"wrong version": {Version: 2, Rules: []PolicyRule{{Name: "a"}}},
		"no rules":      {Version: 1},
		"empty name": {Version: 1, Rules: []PolicyRule{
			{Name: "", Match: PolicyMatch{}},
		}},
		"duplicate name": {Version: 1, Rules: []PolicyRule{
			{Name: "x"}, {Name: "x"},
		}},
		"unknown difficulty": {Version: 1, Rules: []PolicyRule{
			{Name: "a", Select: PolicySelect{Difficulty: "harder"}},
		}},
		"unknown tier": {Version: 1, Rules: []PolicyRule{
			{Name: "a", Match: PolicyMatch{Tier: "Insane"}},
		}},
	}
	for name, p := range cases {
		p := p
		t.Run(name, func(t *testing.T) {
			if err := p.Validate(); err == nil {
				t.Fatalf("%s: expected validation error", name)
			}
		})
	}
}

// TestPolicy_FirstMatchingRule_priority confirms the matcher honours
// rule order. A High-tier profile with low quiz accuracy must hit
// "struggling-high" before "high", even though both predicates fire.
func TestPolicy_FirstMatchingRule_priority(t *testing.T) {
	p := adeTestPolicy()

	freshProfile := UserProfile{Tier: "Low", Campaigns: 0}
	if got := p.FirstMatchingRule(freshProfile); got == nil || got.Name != "fresh" {
		t.Fatalf("fresh: got %+v, want fresh", got)
	}

	struggling := UserProfile{
		Tier:         "High",
		Campaigns:    5,
		QuizAnswered: 10,
		QuizAccuracy: 0.3,
	}
	if got := p.FirstMatchingRule(struggling); got == nil || got.Name != "struggling-high" {
		t.Fatalf("struggling: got %+v, want struggling-high", got)
	}

	// Same tier, but quiz accuracy is high enough — struggling-high
	// must NOT match; "high" takes over.
	high := UserProfile{
		Tier:         "High",
		Campaigns:    5,
		QuizAnswered: 10,
		QuizAccuracy: 0.8,
	}
	if got := p.FirstMatchingRule(high); got == nil || got.Name != "high" {
		t.Fatalf("high: got %+v, want high", got)
	}

	// Low-tier, enough campaigns to miss "fresh". Must fall through
	// to the catch-all default.
	medium := UserProfile{Tier: "Low", Campaigns: 3}
	if got := p.FirstMatchingRule(medium); got == nil || got.Name != "default" {
		t.Fatalf("default: got %+v, want default", got)
	}
}

// TestPolicy_QuizAccuracyMax_ignoresEmptySample guards the matcher
// against a subtle class of bugs: a profile with zero quiz answers
// has QuizAccuracy=0, which would spuriously match "accuracy <= 0.5"
// unless the matcher gates on sample size. The comment in the
// matcher calls this out; the test locks it in.
func TestPolicy_QuizAccuracyMax_ignoresEmptySample(t *testing.T) {
	rule := PolicyRule{
		Name:  "r",
		Match: PolicyMatch{Tier: "High", QuizAccuracyMax: f64Ptr(0.5)},
	}
	noQuizYet := UserProfile{Tier: "High", QuizAccuracy: 0, QuizAnswered: 0}
	if rule.Matches(noQuizYet) {
		t.Fatal("quiz_accuracy_max must not match a profile with zero answered quizzes")
	}
	oneAnsweredPerfect := UserProfile{Tier: "High", QuizAccuracy: 1.0, QuizAnswered: 1}
	if rule.Matches(oneAnsweredPerfect) {
		t.Fatal("perfect accuracy must not satisfy QuizAccuracyMax=0.5")
	}
	oneAnsweredPoor := UserProfile{Tier: "High", QuizAccuracy: 0.2, QuizAnswered: 1}
	if !rule.Matches(oneAnsweredPoor) {
		t.Fatal("below-threshold accuracy on an answered profile must match")
	}
}

// adeTestChain is a small helper that builds a Step-list-only chain —
// enough shape for the select filter tests below without a real
// registry round-trip.
func adeTestChain(id string, steps []Step, teaching Teaching) *AttackChain {
	return &AttackChain{Id: id, Version: 1, Name: id, Steps: steps, Teaching: teaching}
}

// TestChainMatchesSelect_coverEveryFilter runs each predicate in
// isolation so a regression in one branch cannot hide behind
// another. The test chains are intentionally minimal — just enough
// shape for the predicate under test.
func TestChainMatchesSelect_coverEveryFilter(t *testing.T) {
	password := adeTestChain("pw", []Step{
		{Id: "a", Kind: StepFormSubmitted, Inputs: []Input{{Type: InputPassword, HashOnCapture: true}}},
	}, Teaching{})
	otpAndPassword := adeTestChain("pwotp", []Step{
		{Id: "a", Kind: StepFormSubmitted, Inputs: []Input{{Type: InputPassword, HashOnCapture: true}}},
		{Id: "b", Kind: StepOTPSubmitted, Inputs: []Input{{Type: InputOTP, HashOnCapture: true}}},
	}, Teaching{})
	otpAndPassword.Steps[0].Mitre = []string{"T1566.002"}
	otpAndPassword.Steps[1].Mitre = []string{"T1621", "T1528"}

	// Difficulty gate.
	ok, reason := chainMatchesSelect(password, PolicySelect{Difficulty: DifficultyMedium}, UserProfile{})
	if !ok {
		t.Errorf("single-sensitive chain is medium; got rejected (%s)", reason)
	}
	ok, _ = chainMatchesSelect(password, PolicySelect{Difficulty: DifficultyHard}, UserProfile{})
	if ok {
		t.Errorf("medium chain must not satisfy a hard rule")
	}

	// MitreIncludes positive + negative.
	if ok, _ := chainMatchesSelect(otpAndPassword, PolicySelect{MitreIncludes: []string{"T1528"}}, UserProfile{}); !ok {
		t.Errorf("chain contains T1528 but was rejected")
	}
	ok, _ = chainMatchesSelect(otpAndPassword, PolicySelect{MitreIncludes: []string{"T9999"}}, UserProfile{})
	if ok {
		t.Errorf("chain must be rejected when required technique is missing")
	}

	// MitreExcludes.
	ok, _ = chainMatchesSelect(otpAndPassword, PolicySelect{MitreExcludes: []string{"T1621"}}, UserProfile{})
	if ok {
		t.Errorf("chain containing banned technique must be rejected")
	}

	// MitreNovelOnly — rejects when profile has already seen the tech.
	profileWithT1621 := UserProfile{MitreCoverage: []string{"T1621"}}
	ok, reason = chainMatchesSelect(otpAndPassword, PolicySelect{MitreNovelOnly: true}, profileWithT1621)
	if ok {
		t.Errorf("novel-only must reject repeat, got accept")
	}
	if !strings.HasPrefix(reason, "mitre_already_seen:") {
		t.Errorf("novel-only rejection reason: got %q, want mitre_already_seen:*", reason)
	}

	// MaxSteps.
	ok, _ = chainMatchesSelect(otpAndPassword, PolicySelect{MaxSteps: 1}, UserProfile{})
	if ok {
		t.Errorf("chain with 2 steps must be rejected under MaxSteps=1")
	}

	// RequireQuizStep.
	noQuiz := adeTestChain("nq", []Step{{Id: "a", Kind: StepFormShown}}, Teaching{})
	ok, _ = chainMatchesSelect(noQuiz, PolicySelect{RequireQuizStep: true}, UserProfile{})
	if ok {
		t.Errorf("chain without a quiz step must fail RequireQuizStep")
	}
	withQuiz := adeTestChain("q", []Step{
		{Id: "a", Kind: StepFormShown, Quiz: &Quiz{Question: "?", Choices: []string{"a", "b"}, Correct: 0}},
	}, Teaching{})
	if ok, _ := chainMatchesSelect(withQuiz, PolicySelect{RequireQuizStep: true}, UserProfile{}); !ok {
		t.Errorf("chain with a quiz step was rejected")
	}
}

// TestChainDifficulty_countsSensitiveInputs anchors the difficulty
// classifier: zero sensitive steps → easy, one → medium, two or
// more → hard. The classifier is deliberately input-based (not
// kind-based) so adding a new step kind cannot silently rebalance
// the entire policy library.
func TestChainDifficulty_countsSensitiveInputs(t *testing.T) {
	easy := adeTestChain("e", []Step{{Id: "a", Kind: StepEmailSent}}, Teaching{})
	if got := chainDifficulty(easy); got != DifficultyEasy {
		t.Errorf("no sensitive inputs: got %q, want easy", got)
	}

	medium := adeTestChain("m", []Step{
		{Id: "a", Kind: StepFormSubmitted, Inputs: []Input{{Type: InputPassword, HashOnCapture: true}}},
	}, Teaching{})
	if got := chainDifficulty(medium); got != DifficultyMedium {
		t.Errorf("one sensitive input: got %q, want medium", got)
	}

	hard := adeTestChain("h", []Step{
		{Id: "a", Kind: StepFormSubmitted, Inputs: []Input{{Type: InputPassword, HashOnCapture: true}}},
		{Id: "b", Kind: StepOTPSubmitted, Inputs: []Input{{Type: InputOTP, HashOnCapture: true}}},
	}, Teaching{})
	if got := chainDifficulty(hard); got != DifficultyHard {
		t.Errorf("two sensitive inputs: got %q, want hard", got)
	}
}

// TestParsePolicyJSON_roundtrip loads the default policy shape as a
// JSON byte string and checks the parser accepts it and preserves
// rule order. This mirrors the startup path in models.Setup.
func TestParsePolicyJSON_roundtrip(t *testing.T) {
	raw := []byte(`{
      "version": 1,
      "rules": [
        {"name":"fresh","match":{"campaigns_max":0},"select":{"difficulty":"easy"}},
        {"name":"default","match":{},"select":{"difficulty":"medium"}}
      ]
    }`)
	p, err := ParsePolicyJSON(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(p.Rules) != 2 || p.Rules[0].Name != "fresh" || p.Rules[1].Name != "default" {
		t.Errorf("rules preserved order? got %+v", p.Rules)
	}
	if p.Rules[0].Select.Difficulty != DifficultyEasy {
		t.Errorf("select decoded: got %q, want %q", p.Rules[0].Select.Difficulty, DifficultyEasy)
	}
}
