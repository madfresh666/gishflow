package api

import (
	"net/http"

	ctx "github.com/gophish/gophish/context"
	"github.com/gophish/gophish/models"
)

// RiskForecast handles GET /api/risk/forecast?email=<address>.
// Returns a Holt double-exponential projection of the recipient's
// risk score at 30, 60, and 90 days out under a "no new training"
// counterfactual. 422 when the recipient has too few observations
// for the method to stabilize; 404 when no results reference the
// email at all.
func (as *Server) RiskForecast(w http.ResponseWriter, r *http.Request) {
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
	fc, err := models.ForecastRisk(uid, email)
	if err != nil {
		switch err {
		case models.ErrRecipientNotFound:
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusNotFound)
		case models.ErrInsufficientHistory:
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusUnprocessableEntity)
		default:
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
		}
		return
	}
	JSONResponse(w, fc, http.StatusOK)
}
