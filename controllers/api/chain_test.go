package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

// Keep the compiler aware that models is actually used even if the
// imports look unused after refactors.
var _ = models.Campaign{}
