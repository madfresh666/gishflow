package models

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gophish/gophish/config"
)

// TestParseVariants covers the three shapes the model might return: a wrapped
// object, a fenced code block, and a bare array.
func TestParseVariants(t *testing.T) {
	object := `{"variants":[{"subject":"Reset your password","body_html":"<p>Hi {{.FirstName}}</p>","red_flags":["urgency","generic link"]}]}`
	v, err := parseVariants(object)
	if err != nil || len(v) != 1 {
		t.Fatalf("object: err=%v n=%d", err, len(v))
	}
	if v[0].Subject != "Reset your password" || len(v[0].RedFlags) != 2 {
		t.Errorf("object parsed wrong: %+v", v[0])
	}

	fenced := "Here you go:\n```json\n{\"variants\":[{\"subject\":\"A\",\"body_html\":\"<p>x</p>\",\"red_flags\":[]},{\"subject\":\"B\",\"body_html\":\"<p>y</p>\",\"red_flags\":[]}]}\n```\nHope that helps!"
	v, err = parseVariants(fenced)
	if err != nil || len(v) != 2 {
		t.Fatalf("fenced: err=%v n=%d", err, len(v))
	}

	bare := `[{"subject":"Only one","body_html":"<p>z</p>","red_flags":["threat"]}]`
	v, err = parseVariants(bare)
	if err != nil || len(v) != 1 || v[0].Subject != "Only one" {
		t.Fatalf("bare: err=%v n=%d", err, len(v))
	}

	if _, err := parseVariants("sorry, I cannot help with that"); err == nil {
		t.Error("expected an error for a non-JSON response")
	}
}

// TestBuildPretextPrompt checks the prompt carries the scenario, language, and
// count, and instructs the model to use Gophish template variables.
func TestBuildPretextPrompt(t *testing.T) {
	system, user := buildPretextPrompt("IT password reset", "university staff", "Thai", 3)
	if !strings.Contains(system, "{{.URL}}") || !strings.Contains(system, "{{.FirstName}}") {
		t.Error("system prompt should reference Gophish template variables")
	}
	if !strings.Contains(system, "Thai") {
		t.Error("system prompt should carry the language")
	}
	if !strings.Contains(user, "IT password reset") || !strings.Contains(user, "3") {
		t.Errorf("user prompt missing scenario/count: %q", user)
	}
}

// TestBuildChainPrompt covers the C10 generator's prompt contract: it
// must inline the closed-vocabulary step kinds and the hash-on-capture
// rule so the model doesn't drift into kinds the Go validator will
// reject. If this test stops passing, the chain generator's convergence
// rate drops.
func TestBuildChainPrompt(t *testing.T) {
	system, user := buildChainPrompt("payroll fraud", "KKU staff", "Thai")
	// Every closed-vocab step kind must be named.
	for _, kind := range []string{
		"email_sent", "email_opened", "link_clicked", "form_shown",
		"form_submitted", "otp_shown", "otp_submitted", "approval_shown",
		"approval_clicked", "report_received",
	} {
		if !strings.Contains(system, kind) {
			t.Errorf("system prompt missing step kind %q", kind)
		}
	}
	for _, s := range []string{"hash_on_capture", "Exactly one entry step", "No cycles", "Thai"} {
		if !strings.Contains(system, s) {
			t.Errorf("system prompt missing guard %q", s)
		}
	}
	if !strings.Contains(user, "payroll fraud") || !strings.Contains(user, "KKU staff") {
		t.Errorf("user prompt missing scenario/context: %q", user)
	}
}

// aiStubOpenAIResponse wraps a content string as an OpenAI
// chat-completions response so the httptest server can impersonate the
// AI provider. The content is JSON-escaped via encoding/json so quoted
// chain fixtures survive the round-trip.
func aiStubOpenAIResponse(content string) string {
	body := map[string]interface{}{
		"choices": []map[string]interface{}{
			{"message": map[string]string{"content": content}},
		},
	}
	raw, _ := json.Marshal(body)
	return string(raw)
}

// TestGenerateChain_validationLoopRecoversFromBadFirstAttempt is the
// heart of C10: the generator must call the model again when the Go
// validator rejects the output. The stub server returns a malformed
// chain on attempt 1 and a valid one on attempt 2; the audit trail
// must record both.
func TestGenerateChain_validationLoopRecoversFromBadFirstAttempt(t *testing.T) {
	attempts := 0
	// Valid two-step chain the stub returns on attempt 2.
	goodChain := `{"id":"ai","version":1,"name":"ai","steps":[` +
		`{"id":"a","kind":"email_sent","next":"b"},` +
		`{"id":"b","kind":"link_clicked"}],"teaching":{"per_step":{}}}`
	// Malformed chain (unknown kind) on attempt 1.
	badChain := `{"id":"ai","version":1,"name":"ai","steps":[` +
		`{"id":"a","kind":"NOT_A_KIND","next":"b"},` +
		`{"id":"b","kind":"link_clicked"}],"teaching":{"per_step":{}}}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		var body string
		if attempts == 1 {
			body = aiStubOpenAIResponse(badChain)
		} else {
			body = aiStubOpenAIResponse(goodChain)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	// Point the AI layer at the stub.
	origConf := conf
	defer func() { conf = origConf }()
	conf = &config.Config{AIConf: config.AIConfig{
		BaseURL:  srv.URL,
		APIKey:   "test",
		Model:    "stub",
		Provider: "openai",
	}}

	chain, issues, err := GenerateChain("test scenario", "test context", "English", "", 3)
	if err != nil {
		t.Fatalf("unexpected err: %v (issues %+v)", err, issues)
	}
	if chain == nil || chain.Id != "ai" {
		t.Fatalf("expected chain id=ai, got %+v", chain)
	}
	if attempts != 2 {
		t.Errorf("expected 2 AI calls, got %d", attempts)
	}
	if len(issues) != 2 {
		t.Fatalf("expected 2 audit entries, got %+v", issues)
	}
	if issues[0].Error == "" {
		t.Errorf("attempt 1 should record the validator error")
	}
	if issues[1].Error != "" {
		t.Errorf("attempt 2 should be clean, got %q", issues[1].Error)
	}
}

// TestGenerateChain_givesUpAfterMaxAttempts keeps the audit trail
// honest when the model never converges — the final error is returned
// and every rejected attempt is in the trail.
func TestGenerateChain_givesUpAfterMaxAttempts(t *testing.T) {
	badChain := `{"id":"ai","version":1,"name":"ai","steps":[{"id":"a","kind":"nope"}],"teaching":{"per_step":{}}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(aiStubOpenAIResponse(badChain)))
	}))
	defer srv.Close()

	origConf := conf
	defer func() { conf = origConf }()
	conf = &config.Config{AIConf: config.AIConfig{
		BaseURL: srv.URL, APIKey: "test", Model: "stub", Provider: "openai",
	}}

	chain, issues, err := GenerateChain("s", "c", "", "", 2)
	if err == nil {
		t.Fatalf("expected error after 2 bad attempts")
	}
	if chain != nil {
		t.Fatalf("no chain should be returned on failure, got %+v", chain)
	}
	if len(issues) != 2 {
		t.Fatalf("expected 2 audit entries, got %+v", issues)
	}
}

// --------------------------------------------------------------------
// Enhancement #4 — Self-Redteam credibility scoring tests
// (pure-logic: no AI round-trips, so no httptest.Server needed)
// --------------------------------------------------------------------

// TestCredibilityVerdict_bands anchors the threshold table so the UI
// can trust the band mapping. The boundary values are the critical
// ones — off-by-one on these decides whether a chain gets human review.
func TestCredibilityVerdict_bands(t *testing.T) {
	cases := []struct {
		score int
		want  string
	}{
		{0, CredibilityVerdictWeak},
		{redteamApproveMin - 1, CredibilityVerdictWeak},
		{redteamApproveMin, CredibilityVerdictApproved},
		{(redteamApproveMin + redteamReviewFloor) / 2, CredibilityVerdictApproved},
		{redteamReviewFloor - 1, CredibilityVerdictApproved},
		{redteamReviewFloor, CredibilityVerdictRequiresReview},
		{100, CredibilityVerdictRequiresReview},
	}
	for _, c := range cases {
		if got := credibilityVerdict(c.score); got != c.want {
			t.Errorf("score=%d: got %q, want %q", c.score, got, c.want)
		}
	}
}

// TestParseCredibilityReport_cleanJSON confirms the happy path: a
// typical bare JSON response produces the expected verdict + flags,
// and the mirror field RedFlags gets populated alongside Flags for
// legacy template compatibility.
func TestParseCredibilityReport_cleanJSON(t *testing.T) {
	raw := `{"score":72,"rationale":"Convincing OTP step but domain is flagged","flags":["urgency_language","otp_capture"]}`
	rep, err := parseCredibilityReport(raw)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if rep.Score != 72 {
		t.Errorf("score: got %d, want 72", rep.Score)
	}
	if rep.Verdict != CredibilityVerdictApproved {
		t.Errorf("verdict: got %q, want %q", rep.Verdict, CredibilityVerdictApproved)
	}
	if len(rep.Flags) != 2 || rep.Flags[0] != "urgency_language" {
		t.Errorf("flags: got %v, want [urgency_language otp_capture]", rep.Flags)
	}
	if len(rep.RedFlags) != len(rep.Flags) {
		t.Errorf("RedFlags should mirror Flags, got %v vs %v", rep.RedFlags, rep.Flags)
	}
}

// TestParseCredibilityReport_toleratesFences keeps parse behaviour
// consistent with the rest of the AI pipeline (pretext, quiz). Some
// providers wrap output in a fenced block even when the system prompt
// forbids it — the parser must still extract the JSON.
func TestParseCredibilityReport_toleratesFences(t *testing.T) {
	raw := "```json\n{\"score\":92,\"rationale\":\"Attacker-grade\",\"flags\":[\"lookalike_domain\",\"consent_grant\"]}\n```"
	rep, err := parseCredibilityReport(raw)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if rep.Verdict != CredibilityVerdictRequiresReview {
		t.Errorf("fenced high score: verdict %q, want %q", rep.Verdict, CredibilityVerdictRequiresReview)
	}
}

// TestParseCredibilityReport_clampsAndDedupes guards against a model
// that returns an out-of-range score or a sloppy flag list. The score
// is clamped to [0, 100], and flags are lowercase-trimmed + deduped +
// capped so a flood of duplicate tags cannot blow up the UI render.
func TestParseCredibilityReport_clampsAndDedupes(t *testing.T) {
	raw := `{"score":999,"rationale":"","flags":["URGENCY","urgency","  urgency  ","consent","consent","CONSENT","otp","lookalike","brand","auth","time","extra"]}`
	rep, err := parseCredibilityReport(raw)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if rep.Score != redteamScoreMax {
		t.Errorf("clamped score: got %d, want %d", rep.Score, redteamScoreMax)
	}
	if len(rep.Flags) > redteamFlagMaxCount {
		t.Errorf("flag cap: got %d flags, want <= %d", len(rep.Flags), redteamFlagMaxCount)
	}
	seen := map[string]bool{}
	for _, f := range rep.Flags {
		if seen[f] {
			t.Errorf("duplicate flag after normalisation: %q in %v", f, rep.Flags)
		}
		seen[f] = true
	}
}

// TestParseCredibilityReport_rejectsMalformed returns an error (not a
// panic or a zero-value report) when the input is not even JSON-like.
// This drives the caller into the scorer_unavailable path.
func TestParseCredibilityReport_rejectsMalformed(t *testing.T) {
	if _, err := parseCredibilityReport("I think this is a 7 out of 10 phishing chain."); err == nil {
		t.Fatal("expected parse error on prose-only input")
	}
}

// TestBuildRedTeamPrompt_mentionsCriticalKeywords is a sanity check
// on the prompt: if any of these anchors disappear the scorer's
// behaviour could silently drift. The thesis depends on the prompt
// being recoverable from git — this test fails loudly if someone
// edits out a critical instruction.
func TestBuildRedTeamPrompt_mentionsCriticalKeywords(t *testing.T) {
	system, user := buildRedTeamPrompt(`{"id":"demo"}`)
	for _, must := range []string{"0-39", "40-84", "85-100", "rationale", "flags", "Output ONLY"} {
		if !strings.Contains(system, must) {
			t.Errorf("system prompt missing anchor %q", must)
		}
	}
	if !strings.Contains(user, `"id":"demo"`) {
		t.Errorf("user prompt should quote the chain JSON verbatim")
	}
}
