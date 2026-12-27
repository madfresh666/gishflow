package models

import (
	"testing"
	"time"
)

// consent_test.go — pure-logic tests for the consent gate. DB
// upsert and read lives behind the integration suite; the gate
// decisions (IsKnown*, NormalizeConsentLevel, ConsentAllows) are
// fully covered here so a regression lands before the DB layer.

// TestNormalizeConsentLevel_whitespaceAndCase anchors the lenient
// input handling the admin API relies on — a user typing "  High_Risk  "
// in a form must round-trip through the same table as a programmatic
// caller sending "high_risk".
func TestNormalizeConsentLevel_whitespaceAndCase(t *testing.T) {
	cases := map[string]string{
		"  Standard  ": ConsentLevelStandard,
		"HIGH_RISK":    ConsentLevelHighRisk,
		"none":         ConsentLevelNone,
		"":             ConsentLevelStandard, // empty defaults
		"\tstandard\n": ConsentLevelStandard,
	}
	for in, want := range cases {
		if got := NormalizeConsentLevel(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestIsKnownConsentLevel_acceptsCanonicalAndNormalized confirms the
// validator accepts both the canonical string and a casually-cased
// variant, and rejects anything else.
func TestIsKnownConsentLevel_acceptsCanonicalAndNormalized(t *testing.T) {
	for _, ok := range []string{"none", "standard", "high_risk", "  High_Risk  "} {
		if !IsKnownConsentLevel(ok) {
			t.Errorf("Known(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"low", "extreme", "no_consent"} {
		if IsKnownConsentLevel(bad) {
			t.Errorf("Known(%q) = true, want false", bad)
		}
	}
}

// TestConsentAllows_truthTable locks the gate matrix. If any of
// these branches drift, the thesis's "consent respected" claim
// breaks silently — the test exists specifically to prevent a
// "oh I'll just allow hard under standard for a demo" accident.
func TestConsentAllows_truthTable(t *testing.T) {
	type row struct {
		level, difficulty string
		want              bool
	}
	cases := []row{
		{ConsentLevelNone, DifficultyEasy, false},
		{ConsentLevelNone, DifficultyMedium, false},
		{ConsentLevelNone, DifficultyHard, false},

		{ConsentLevelStandard, DifficultyEasy, true},
		{ConsentLevelStandard, DifficultyMedium, true},
		{ConsentLevelStandard, DifficultyHard, false},

		{ConsentLevelHighRisk, DifficultyEasy, true},
		{ConsentLevelHighRisk, DifficultyMedium, true},
		{ConsentLevelHighRisk, DifficultyHard, true},

		// Unknown values must fail closed (default to standard
		// semantics; unknown difficulty treated as hard).
		{"bogus", DifficultyEasy, true},        // falls back to standard
		{"bogus", DifficultyHard, false},       // standard rejects hard
		{ConsentLevelStandard, "scary", false}, // unknown difficulty treated as hard-like
	}
	for _, c := range cases {
		if got := ConsentAllows(c.level, c.difficulty); got != c.want {
			t.Errorf("ConsentAllows(%q, %q) = %v, want %v", c.level, c.difficulty, got, c.want)
		}
	}
}

// TestConsentAllows_normalizesInput ensures the gate also
// normalizes its inputs — the real request body might carry
// "High_Risk " with a trailing space and we don't want that to
// silently fall through to the default branch.
func TestConsentAllows_normalizesInput(t *testing.T) {
	if !ConsentAllows("  High_Risk  ", "hard") {
		t.Errorf("Normalize failure: high_risk should allow hard")
	}
	if ConsentAllows(" NONE ", "easy") {
		t.Errorf("Normalize failure: none should block everything")
	}
}

// adeTestNow is just a hook to anchor the "expired" test to a
// fixed moment, since EffectiveConsentLevel compares ExpiresAt
// against time.Now(). We can't inject the clock here, so we use
// time arithmetic.
var adeTestNow = time.Now

// TestDefaultConsent_fieldsMatchConstants anchors the synthetic
// row returned when no DB entry exists. A regression that swaps
// the default to "high_risk" would silently green-light hard
// chains for every recipient; this test refuses that.
func TestDefaultConsent_fieldsMatchConstants(t *testing.T) {
	c := defaultConsent(42, "alice@example.com")
	if c.Level != ConsentLevelStandard {
		t.Errorf("default level: got %q, want %q", c.Level, ConsentLevelStandard)
	}
	if c.Id != 0 {
		t.Errorf("default id: got %d, want 0 (sentinel for synthetic row)", c.Id)
	}
	if c.UserId != 42 || c.Email != "alice@example.com" {
		t.Errorf("uid/email not carried: %+v", c)
	}
}
