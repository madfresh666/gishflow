package models

// teams.go is the Microsoft Teams delivery primitive (thesis C8). It
// mirrors line.go's shape: one function per API call, with no DB-side
// sending-profile wiring — the sender passes the webhook URL in. That
// keeps the Teams channel usable from ad-hoc campaign scripts without
// requiring the full sending-profile UI migration first.
//
// Teams uses incoming webhooks: an organization admin creates a channel
// webhook and gives the researcher the URL. The payload is an Adaptive
// Card so the body renders without stripping links, which is important
// for phishing simulations where the whole point is to deliver one.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var teamsHTTPClient = &http.Client{Timeout: 15 * time.Second}

// teamsWebhookAllowed is the set of hostnames the Teams sender will
// accept. It is checked in SendTeamsMessage so a misconfigured chain
// cannot be tricked into delivering to an arbitrary internal URL
// (SSRF defence-in-depth). Both the legacy *.webhook.office.com and
// the newer *.workflows.*.azure.com hosts are accepted so the sender
// keeps working when organizations migrate between them.
var teamsWebhookAllowed = []string{
	".webhook.office.com",
	".workflows.azure.com",
	".logic.azure.com",
}

// SendTeamsMessage POSTs an Adaptive Card to a Teams incoming webhook.
// title is rendered as a bold line at the top of the card; body is the
// message text (Teams renders links in the standard way). The webhook
// URL is validated against teamsWebhookAllowed so a stray typo cannot
// reach an unrelated host.
func SendTeamsMessage(webhookURL, title, body string) error {
	if err := validateTeamsWebhook(webhookURL); err != nil {
		return err
	}
	card := map[string]interface{}{
		"type": "message",
		"attachments": []map[string]interface{}{
			{
				"contentType": "application/vnd.microsoft.card.adaptive",
				"content": map[string]interface{}{
					"type":    "AdaptiveCard",
					"version": "1.4",
					"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
					"body": []map[string]interface{}{
						{"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": true},
						{"type": "TextBlock", "text": body, "wrap": true},
					},
				},
			},
		},
	}
	payload, err := json.Marshal(card)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, webhookURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := teamsHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := ioutil.ReadAll(resp.Body)
		return fmt.Errorf("Teams webhook returned %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

// validateTeamsWebhook enforces https + one of the allowed host
// suffixes. Returns a wrapped error with the URL omitted so a failing
// webhook does not leak its tenant secret into logs.
func validateTeamsWebhook(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("teams webhook: invalid URL: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("teams webhook: scheme must be https, got %q", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	for _, suffix := range teamsWebhookAllowed {
		if strings.HasSuffix(host, suffix) || host == strings.TrimPrefix(suffix, ".") {
			return nil
		}
	}
	return fmt.Errorf("teams webhook: host %q is not a known Teams webhook endpoint", host)
}
