package api

// chain.go exposes the thesis contribution's analytics surface: a single
// endpoint that returns how many victims stopped at each step of a
// multi-step campaign. The handler intentionally keeps zero-victim and
// legacy-funnel cases well-defined so dashboards can call it on every
// campaign without 404 handling.
//
// See doc/thesis/multistep-chain-design.md section 6 for how this fits
// alongside the existing /api/campaigns/{id}/summary endpoints.

import (
	"net/http"
	"sort"
	"strconv"

	ctx "github.com/gophish/gophish/context"
	"github.com/gophish/gophish/models"
	"github.com/gorilla/mux"
)

// chainsListEntry is one row of the chains index exposed to the admin
// UI. Name falls back to Id when the chain file omits it so the UI
// never shows blank options. MitreTechniques is the deduplicated,
// sorted set of ATT&CK technique ids declared across the chain's
// steps — surfaced here so a dashboard can filter by technique with
// one request.
type chainsListEntry struct {
	Id              string   `json:"id"`
	Name            string   `json:"name"`
	Version         int      `json:"version"`
	MitreTechniques []string `json:"mitre_techniques"`
}

// ChainsList handles GET /api/chains and returns every chain loaded by
// the registry at startup. Order is alphabetical by id so the admin UI
// renders a stable list without client-side sorting.
func (as *Server) ChainsList(w http.ResponseWriter, r *http.Request) {
	ids := models.ListChainIds()
	sort.Strings(ids)
	entries := make([]chainsListEntry, 0, len(ids))
	for _, id := range ids {
		c := models.GetChain(id)
		if c == nil {
			continue
		}
		name := c.Name
		if name == "" {
			name = c.Id
		}
		entries = append(entries, chainsListEntry{
			Id:              c.Id,
			Name:            name,
			Version:         c.Version,
			MitreTechniques: c.MitreTechniques(),
		})
	}
	JSONResponse(w, entries, http.StatusOK)
}

// chainFunnelResponse wraps ChainStepCounts with the chain definition so
// the UI can render step labels in the correct order without a second
// fetch. StepsOrder is nil when the chain is unknown to the registry —
// the caller still receives the counts but cannot render them in order.
// MitreTechniques is included so a researcher reading campaign results
// can see what ATT&CK coverage the chain claims without clicking back
// to the chain picker.
type chainFunnelResponse struct {
	models.ChainStepCounts
	StepsOrder      []string `json:"steps_order,omitempty"`
	MitreTechniques []string `json:"mitre_techniques,omitempty"`
}

// CampaignChainFunnel handles GET /api/campaigns/{id}/chain_funnel. The
// 404 path is reserved for the campaign itself not existing; a campaign
// that exists but uses the legacy funnel returns 200 with Total==0 so
// the caller can tell "no chain" apart from "chain with no victims yet".
func (as *Server) CampaignChainFunnel(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	raw := vars["id"]
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		JSONResponse(w, models.Response{Success: false, Message: "invalid campaign id"}, http.StatusBadRequest)
		return
	}

	// Confirm the campaign exists so 404 vs 200-empty stays distinguishable.
	c, err := models.GetCampaign(id, ctx.Get(r, "user_id").(int64))
	if err != nil {
		JSONResponse(w, models.Response{Success: false, Message: "campaign not found"}, http.StatusNotFound)
		return
	}

	counts, ferr := models.GetChainFunnel(id)
	if ferr != nil {
		JSONResponse(w, models.Response{Success: false, Message: ferr.Error()}, http.StatusInternalServerError)
		return
	}

	resp := chainFunnelResponse{ChainStepCounts: counts}
	if c.ChainId != "" {
		if chain := models.GetChain(c.ChainId); chain != nil {
			resp.StepsOrder = make([]string, 0, len(chain.Steps))
			for _, s := range chain.Steps {
				resp.StepsOrder = append(resp.StepsOrder, s.Id)
			}
			resp.MitreTechniques = chain.MitreTechniques()
			if resp.ChainId == "" {
				resp.ChainId = c.ChainId
			}
		}
	}

	JSONResponse(w, resp, http.StatusOK)
}
