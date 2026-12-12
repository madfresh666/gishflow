package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gophish/gophish/models"
)

// TestChainsList_emptyRegistryReturnsEmptyArray exercises the admin-UI
// integration path: with no chain files loaded, /api/chains must respond
// with an empty JSON array, not null — the modal JS iterates the result
// unconditionally.
func TestChainsList_emptyRegistryReturnsEmptyArray(t *testing.T) {
	ctx := setupTest(t)

	req := httptest.NewRequest(http.MethodGet, "/api/chains", nil)
	req.Header.Set("Authorization", "Bearer "+ctx.apiKey)
	w := httptest.NewRecorder()
	ctx.apiServer.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", w.Code, w.Body.String())
	}
	var entries []map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &entries); err != nil {
		t.Fatalf("response is not a JSON array: %v (%s)", err, w.Body.String())
	}
	if len(entries) != 0 {
		t.Fatalf("expected no chains, got %d", len(entries))
	}
}

// TestCampaignChainFunnel_unknownCampaign returns 404 rather than 200-empty
// so the UI can distinguish a missing campaign from a legacy single-step
// one.
func TestCampaignChainFunnel_unknownCampaign(t *testing.T) {
	ctx := setupTest(t)

	req := httptest.NewRequest(http.MethodGet, "/api/campaigns/99999/chain_funnel", nil)
	req.Header.Set("Authorization", "Bearer "+ctx.apiKey)
	w := httptest.NewRecorder()
	ctx.apiServer.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("want 404, got %d: %s", w.Code, w.Body.String())
	}
}

// TestReportPhish_createsCredit exercises the C9 happy path: POST a
// well-formed credit, GET /report_credits returns it.
func TestReportPhish_createsCredit(t *testing.T) {
	ctx := setupTest(t)

	body := `{"reporter_email":"u@example.com","subject":"Suspicious","source":"api"}`
	req := httptest.NewRequest(http.MethodPost, "/api/report_phish", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+ctx.apiKey)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ctx.apiServer.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("POST want 201, got %d: %s", w.Code, w.Body.String())
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/report_credits", nil)
	req2.Header.Set("Authorization", "Bearer "+ctx.apiKey)
	w2 := httptest.NewRecorder()
	ctx.apiServer.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("GET want 200, got %d: %s", w2.Code, w2.Body.String())
	}
	var rows []models.ReportCredit
	if err := json.Unmarshal(w2.Body.Bytes(), &rows); err != nil {
		t.Fatalf("decode: %v (%s)", err, w2.Body.String())
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 credit, got %d", len(rows))
	}
	if rows[0].ReporterEmail != "u@example.com" {
		t.Errorf("unexpected reporter: %q", rows[0].ReporterEmail)
	}
}

// TestReportPhish_rejectsBadSource keeps the ledger clean — the source
// column is small and queried, so the validator refuses anything that
// would pollute it.
func TestReportPhish_rejectsBadSource(t *testing.T) {
	ctx := setupTest(t)

	body := `{"reporter_email":"u@example.com","source":"weird"}`
	req := httptest.NewRequest(http.MethodPost, "/api/report_phish", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+ctx.apiKey)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ctx.apiServer.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d: %s", w.Code, w.Body.String())
	}
}

// Keep the compiler aware that models is actually used even if the
// imports look unused after refactors.
var _ = models.Campaign{}
