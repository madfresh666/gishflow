package api

import (
	"net/http"

	ctx "github.com/gophish/gophish/context"
	"github.com/gophish/gophish/models"
)

// RecipientPurge handles DELETE /api/recipients/{email}. Removes
// every identifying row the operator owns for the given recipient
// — Results, ChainStates, MailLogs, ReportCredits, LineContacts,
// and (where they don't orphan other operators) Targets. Leaves a
// RecipientConsent row at level=none so the erasure request itself
// is auditable. Idempotent — a second call just returns a zero-
// count report.
func (as *Server) RecipientPurge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
		return
	}
	email := r.URL.Query().Get("email")
	if email == "" {
		JSONResponse(w, models.Response{Success: false, Message: "email query parameter is required"}, http.StatusBadRequest)
		return
	}
	uid := ctx.Get(r, "user_id").(int64)
	rep, err := models.PurgeRecipient(uid, email)
	if err != nil {
		JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
		return
	}
	JSONResponse(w, rep, http.StatusOK)
}
