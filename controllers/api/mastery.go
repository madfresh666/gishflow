package api

import (
	"net/http"

	ctx "github.com/gophish/gophish/context"
	"github.com/gophish/gophish/models"
)

// Mastery handles GET /api/mastery?email=<address>. Returns the
// per-tag mastery + spaced-repetition schedule for one recipient.
// 404 when the recipient has no results; 200 otherwise (with an
// empty tags slice if they have results but no quiz data).
func (as *Server) Mastery(w http.ResponseWriter, r *http.Request) {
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
	rep, err := models.BuildMastery(uid, email)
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
