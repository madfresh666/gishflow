package api

// dashboard.go — the fleet-overview endpoint (Enhancement #5). The
// endpoint is a thin wrapper around models.BuildFleetOverview; all
// aggregation logic lives in the model layer so the HTTP surface
// stays testable in isolation.

import (
	"net/http"

	ctx "github.com/gophish/gophish/context"
	"github.com/gophish/gophish/models"
)

// DashboardOverview handles GET /api/dashboard/overview. Response
// shape is models.FleetOverview — see that struct for field-level
// documentation. 500 on DB failure; 200 with an "empty" overview
// when the operator has no participants yet.
func (as *Server) DashboardOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
		return
	}
	uid := ctx.Get(r, "user_id").(int64)
	overview, err := models.BuildFleetOverview(uid)
	if err != nil {
		JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
		return
	}
	JSONResponse(w, overview, http.StatusOK)
}
