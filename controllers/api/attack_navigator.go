package api

// attack_navigator.go wires the ATT&CK Navigator layer export (the
// #1 enhancement in the second batch) to the admin API. The handler
// is deliberately thin: all the shaping and sorting lives in
// models/attack_navigator.go so the HTTP layer can be reasoned about
// in isolation.

import (
	"fmt"
	"net/http"

	ctx "github.com/gophish/gophish/context"
	"github.com/gophish/gophish/models"
)

// AttackNavigator handles GET /api/attack/navigator?scope=user|fleet
// &email=<address>. `scope=user` requires email; `scope=fleet`
// ignores it. The returned Content-Disposition header steers browsers
// toward a .json download so a trainer can hand the file to
// Navigator directly.
//
// 400 — unknown scope, or user scope without email
// 500 — DB failure building the layer
// 200 — the Navigator layer document
func (as *Server) AttackNavigator(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
		return
	}
	scope := r.URL.Query().Get("scope")
	if scope == "" {
		scope = "fleet"
	}
	switch scope {
	case "fleet":
		layer, err := models.BuildFleetNavigatorLayer()
		if err != nil {
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="gishflow-fleet.layer.json"`)
		JSONResponse(w, layer, http.StatusOK)
	case "user":
		email := r.URL.Query().Get("email")
		if email == "" {
			JSONResponse(w, models.Response{Success: false, Message: "email query parameter is required for scope=user"}, http.StatusBadRequest)
			return
		}
		uid := ctx.Get(r, "user_id").(int64)
		layer, err := models.BuildUserNavigatorLayer(uid, email)
		if err != nil {
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="gishflow-user-%s.layer.json"`, email))
		JSONResponse(w, layer, http.StatusOK)
	default:
		JSONResponse(w, models.Response{Success: false, Message: "scope must be 'fleet' or 'user'"}, http.StatusBadRequest)
		return
	}
}
