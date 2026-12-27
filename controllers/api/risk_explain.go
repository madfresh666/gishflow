package api

import (
	"net/http"

	ctx "github.com/gophish/gophish/context"
	"github.com/gophish/gophish/models"
)

// RiskExplain handles GET /api/risk/explain?email=<address>. Returns
// the full per-recipient breakdown — per-result contributions with
// decay multipliers, the additive signals (fast-click bonus, MITRE
// bonus), and the subtractive mitigations (credits, streaks). The
// headline score comes from the same aggregator the dashboard uses
// so the two numbers cannot drift.
func (as *Server) RiskExplain(w http.ResponseWriter, r *http.Request) {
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
	rep, err := models.ExplainRisk(uid, email)
	if err != nil {
		if err == models.ErrRecipientNotFound {
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusNotFound)
			return
		}
		JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
		return
	}
	JSONResponse(w, rep, http.StatusOK)
}
