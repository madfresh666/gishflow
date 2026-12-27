package api

// consent.go — the admin API for recipient consent (Enhancement #4
// in the second batch). The ADE recommender honours consent
// internally; this endpoint lets operators record/update/read the
// consent record out of band.

import (
	"encoding/json"
	"net/http"
	"time"

	ctx "github.com/gophish/gophish/context"
	"github.com/gophish/gophish/models"
)

// consentRequest is the PUT body shape. All fields optional except
// Level and GrantedBy. ExpiresAt is an ISO-8601 string so callers
// can skip it entirely (nil = "no expiry").
type consentRequest struct {
	Level     string     `json:"level"`
	GrantedBy string     `json:"granted_by"`
	Note      string     `json:"note"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// RecipientConsentHandler serves GET / PUT /api/consent?email=...
// and is routed from server.go. GET returns the current effective
// consent record (synthetic if none stored); PUT upserts.
//
// 400 — missing email, invalid level, missing granted_by
// 404 — never (GET always synthesizes; PUT always upserts)
// 500 — DB failure
// 200 — RecipientConsent payload
func (as *Server) RecipientConsentHandler(w http.ResponseWriter, r *http.Request) {
	email := r.URL.Query().Get("email")
	if email == "" {
		JSONResponse(w, models.Response{Success: false, Message: "email query parameter is required"}, http.StatusBadRequest)
		return
	}
	uid := ctx.Get(r, "user_id").(int64)
	switch r.Method {
	case http.MethodGet:
		row, err := models.GetRecipientConsent(uid, email)
		if err != nil {
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
			return
		}
		JSONResponse(w, row, http.StatusOK)
	case http.MethodPut, http.MethodPost:
		var req consentRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			JSONResponse(w, models.Response{Success: false, Message: "Invalid request"}, http.StatusBadRequest)
			return
		}
		if !models.IsKnownConsentLevel(req.Level) {
			JSONResponse(w, models.Response{Success: false, Message: "level must be one of none, standard, high_risk"}, http.StatusBadRequest)
			return
		}
		row, err := models.SetRecipientConsent(uid, email, req.Level, req.GrantedBy, req.Note, req.ExpiresAt)
		if err != nil {
			if err == models.ErrInvalidConsentLevel {
				JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusBadRequest)
				return
			}
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
			return
		}
		JSONResponse(w, row, http.StatusOK)
	default:
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
	}
}
