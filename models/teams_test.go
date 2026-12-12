package models

import (
	"encoding/json"
	"io/ioutil"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestValidateTeamsWebhook_acceptsKnownHosts guards the allowlist from
// drifting — misparsing the Teams URL would let a stray typo reach an
// unrelated host.
func TestValidateTeamsWebhook_acceptsKnownHosts(t *testing.T) {
	ok := []string{
		"https://outlook.webhook.office.com/webhookb2/abc/IncomingWebhook/x/y",
		"https://prod-01.workflows.azure.com/workflows/x/triggers/manual/paths/invoke",
		"https://prod-01.logic.azure.com/workflows/x/triggers/manual/paths/invoke",
	}
	for _, u := range ok {
		if err := validateTeamsWebhook(u); err != nil {
			t.Errorf("want nil for %q, got %v", u, err)
		}
	}
}

// TestValidateTeamsWebhook_rejectsUnknownHosts keeps the SSRF guard
// honest: the sender must not POST credentials to unrelated hosts.
func TestValidateTeamsWebhook_rejectsUnknownHosts(t *testing.T) {
	bad := []string{
		"https://evil.example.com/webhookb2/x",
		"http://outlook.webhook.office.com/path", // http, not https
		"ftp://anywhere",
		":: not a url",
	}
	for _, u := range bad {
		if err := validateTeamsWebhook(u); err == nil {
			t.Errorf("want error for %q, got nil", u)
		}
	}
}

// TestSendTeamsMessage_postsAdaptiveCard captures the payload the sender
// actually sends: an Adaptive Card wrapped as a Teams message. The test
// stands up an httptest server, patches the allowlist to accept it, and
// asserts the POST shape.
func TestSendTeamsMessage_postsAdaptiveCard(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = ioutil.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Swap the allowlist and HTTP client for the test — the test
	// server's hostname is 127.0.0.1 with a self-signed cert.
	origAllowed := teamsWebhookAllowed
	origClient := teamsHTTPClient
	defer func() {
		teamsWebhookAllowed = origAllowed
		teamsHTTPClient = origClient
	}()
	teamsWebhookAllowed = []string{"127.0.0.1"}
	teamsHTTPClient = srv.Client()

	if err := SendTeamsMessage(srv.URL, "Security update", "Please click <a>here</a>"); err != nil {
		t.Fatalf("send: %v", err)
	}
	if len(gotBody) == 0 {
		t.Fatalf("no body received")
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal(gotBody, &parsed); err != nil {
		t.Fatalf("payload not JSON: %v (%s)", err, gotBody)
	}
	if parsed["type"] != "message" {
		t.Errorf("outer type: got %v", parsed["type"])
	}
	// Spot-check the card body carries the title and body text.
	raw := string(gotBody)
	if !strings.Contains(raw, "Security update") || !strings.Contains(raw, "Please click") {
		t.Errorf("payload missing fields: %s", raw)
	}
}

// TestSendTeamsMessage_returnsErrorOnBadWebhook keeps a failed delivery
// visible to the caller; silent drops would be worse than bouncing.
func TestSendTeamsMessage_returnsErrorOnBadWebhook(t *testing.T) {
	err := SendTeamsMessage("https://evil.example.com/webhook", "x", "y")
	if err == nil {
		t.Fatalf("expected error for unknown host")
	}
	if !strings.Contains(err.Error(), "not a known Teams webhook endpoint") {
		t.Errorf("unexpected error: %v", err)
	}
}
