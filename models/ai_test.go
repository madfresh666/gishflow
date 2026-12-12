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
