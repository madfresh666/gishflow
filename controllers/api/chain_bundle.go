package api

// chain_bundle.go — wire the chain bundle export + import to the
// admin API. The handler handles both GET (export) and POST
// (import) on the same path so the admin UI can use the same URL.

import (
	"encoding/json"
	"io/ioutil"
	"net/http"

	"github.com/gophish/gophish/models"
)

// ChainBundle handles GET + POST /api/chains/bundle. GET returns
// the current registry + policy + optional profile as one JSON
// document. POST accepts the same shape, validates it, and merges
// chains into the registry.
//
//	GET  /api/chains/bundle?profile=default
//	POST /api/chains/bundle   (body = ChainBundle JSON)
func (as *Server) ChainBundle(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		profile := r.URL.Query().Get("profile")
		bundle, err := models.BuildChainBundle(profile)
		if err != nil {
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="gishflow-chains.bundle.json"`)
		JSONResponse(w, bundle, http.StatusOK)
	case http.MethodPost:
		data, err := ioutil.ReadAll(r.Body)
		if err != nil {
			JSONResponse(w, models.Response{Success: false, Message: "read body: " + err.Error()}, http.StatusBadRequest)
			return
		}
		bundle, err := models.ParseChainBundle(data)
		if err != nil {
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusBadRequest)
			return
		}
		applied, err := models.ApplyChainBundle(bundle)
		if err != nil {
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
			return
		}
		JSONResponse(w, map[string]interface{}{"applied_chains": applied}, http.StatusOK)
	default:
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
	}
	_ = json.NewDecoder // keep encoding/json referenced for future variants
}
