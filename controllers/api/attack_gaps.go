package api

// attack_gaps.go — gap analyzer handler (third-batch #2).
//
//   GET /api/attack/gaps?profile=default
//
// Loads the named bundled profile (or the default one) and returns
// the coverage report. Thin — all logic lives in the model layer.

import (
	"net/http"

	ctx "github.com/gophish/gophish/context"
	"github.com/gophish/gophish/models"
)

// AttackGaps handles GET /api/attack/gaps. The "profile" query
// parameter names a file in attack_profiles/; defaulting to
// "default" when omitted keeps the common case a zero-click
// request.
func (as *Server) AttackGaps(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
		return
	}
	name := r.URL.Query().Get("profile")
	if name == "" {
		name = "default"
	}
	profile, err := models.LoadBundledAttackProfile(name)
	if err != nil {
		JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusBadRequest)
		return
	}
	uid := ctx.Get(r, "user_id").(int64)
	report, err := models.AttackGapsFromProfile(uid, profile)
	if err != nil {
		JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
		return
	}
	JSONResponse(w, report, http.StatusOK)
}
