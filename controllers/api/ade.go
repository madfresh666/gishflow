package api

// ade.go wires the Adaptive Difficulty Engine (Enhancement #2) into
// the admin API. ADE's whole value proposition is auditability so
// the handler returns the full Recommendation — profile snapshot,
// matched rule, and per-chain verdict list — rather than only the
// winning chain id. Operators who want one-shot integration can
// still read `.chain`; the rest is there for the admin UI and the
// thesis evaluation.

import (
	"net/http"

	ctx "github.com/gophish/gophish/context"
	"github.com/gophish/gophish/models"
)

// ADERecommend handles GET /api/ade/recommend?email=<address>.
//
// 400 — missing email query param
// 404 — recipient unknown under this operator (empty recommendation)
// 503 — no active policy loaded (operator forgot to set one)
// 200 — recommendation payload (chain, matched_rule, profile, considered)
func (as *Server) ADERecommend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
		return
	}
	email := r.URL.Query().Get("email")
	if email == "" {
		JSONResponse(w, models.Response{Success: false, Message: "email query parameter is required"}, http.StatusBadRequest)
		return
	}
	uid := ctx.Get(r, "user_id").(int64)
	rec, err := models.RecommendChain(uid, email)
	if err != nil {
		if err == models.ErrNoActivePolicy {
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusServiceUnavailable)
			return
		}
		JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
		return
	}
	JSONResponse(w, rec, http.StatusOK)
}

// ADEPolicy handles GET /api/ade/policy. Returns the active policy
// document so the admin UI can render the rule list without having
// to re-read the file. Returns 503 when no policy is loaded so the
// UI can distinguish "no policy" from "empty rule set" (which the
// loader refuses).
func (as *Server) ADEPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
		return
	}
	p := models.GetActivePolicy()
	if p == nil {
		JSONResponse(w, models.Response{Success: false, Message: "no active policy"}, http.StatusServiceUnavailable)
		return
	}
	JSONResponse(w, p, http.StatusOK)
}
