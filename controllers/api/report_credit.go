package api

// report_credit.go wires the thesis C9 feature into the admin API.
// Admins (or a mail-forwarder running against the API) post a
// forwarded-report payload and get back a stored credit row. The
// risk-score aggregator reads the same ledger so a credited reporter's
// susceptibility score drops without the admin touching another table.

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	ctx "github.com/gophish/gophish/context"
	"github.com/gophish/gophish/models"
)

// reportCreditRequest is the body posted to POST /api/report_phish. It
// covers the three sources the thesis supports — "api" for direct
// calls, "imap" for a background mailbox poller, "manual" for admin
// correction. received_at is optional and defaults to now when omitted.
type reportCreditRequest struct {
	ReporterEmail string    `json:"reporter_email"`
	Subject       string    `json:"subject"`
	Source        string    `json:"source"`
	ReceivedAt    time.Time `json:"received_at"`
}

// ReportCredits handles GET /api/report_credits (list the operator's
// credits) and POST /api/report_phish (append a credit). Keeping both
// on one handler keeps route registration small and the model's
// ownership checks in one place.
func (as *Server) ReportCredits(w http.ResponseWriter, r *http.Request) {
	uid := ctx.Get(r, "user_id").(int64)
	switch r.Method {
	case http.MethodGet:
		rows, err := models.GetReportCredits(uid)
		if err != nil {
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
			return
		}
		JSONResponse(w, rows, http.StatusOK)
	case http.MethodPost:
		var req reportCreditRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			JSONResponse(w, models.Response{Success: false, Message: "Invalid request"}, http.StatusBadRequest)
			return
		}
		rc := &models.ReportCredit{
			UserId:        uid,
			ReporterEmail: req.ReporterEmail,
			Subject:       req.Subject,
			Source:        req.Source,
			ReceivedAt:    req.ReceivedAt,
		}
		if err := models.CreateReportCredit(rc); err != nil {
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusBadRequest)
			return
		}
		JSONResponse(w, rc, http.StatusCreated)
	default:
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
	}
}

// ReporterLeaderboard handles GET /api/report_credits/leaderboard. It
// returns the top-N reporters for the operator, ranked by credits then
// streak. Powers the admin-UI ranking widget that nudges occasional
// reporters toward the next badge tier (Enhancement #5 — gamification
// on top of C9).
//
// Query params:
//
//	limit  — optional, clamped to [1, 100] by the model layer (default 10).
func (as *Server) ReporterLeaderboard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
		return
	}
	uid := ctx.Get(r, "user_id").(int64)
	limit := 10
	if q := r.URL.Query().Get("limit"); q != "" {
		if n, err := strconv.Atoi(q); err == nil {
			limit = n
		}
	}
	rows, err := models.GetReporterLeaderboard(uid, limit)
	if err != nil {
		JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
		return
	}
	JSONResponse(w, rows, http.StatusOK)
}
