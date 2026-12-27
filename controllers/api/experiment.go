package api

// experiment.go — admin API for the A/B experimentation framework
// (Enhancement #2 in the second batch). Four handlers, routed from
// server.go:
//
//   GET    /experiments            — list
//   POST   /experiments            — create
//   GET    /experiments/{id}       — read one
//   POST   /experiments/{id}/conclude   — mark concluded
//   GET    /experiments/{id}/results    — compute statistics
//
// The handlers are thin — model.go does the work — so the HTTP
// surface remains easy to review and the stats remain testable
// without a running server.

import (
	"encoding/json"
	"net/http"
	"strconv"

	ctx "github.com/gophish/gophish/context"
	"github.com/gophish/gophish/models"
	"github.com/gorilla/mux"
)

// experimentCreateRequest is the POST body shape.
type experimentCreateRequest struct {
	Name            string `json:"name"`
	Hypothesis      string `json:"hypothesis"`
	VariantAChainId string `json:"variant_a_chain_id"`
	VariantBChainId string `json:"variant_b_chain_id"`
}

// Experiments handles GET and POST on /api/experiments.
func (as *Server) Experiments(w http.ResponseWriter, r *http.Request) {
	uid := ctx.Get(r, "user_id").(int64)
	switch r.Method {
	case http.MethodGet:
		xs, err := models.ListExperiments(uid)
		if err != nil {
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
			return
		}
		JSONResponse(w, xs, http.StatusOK)
	case http.MethodPost:
		var req experimentCreateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			JSONResponse(w, models.Response{Success: false, Message: "Invalid request"}, http.StatusBadRequest)
			return
		}
		exp, err := models.CreateExperiment(uid, req.Name, req.Hypothesis, req.VariantAChainId, req.VariantBChainId)
		if err != nil {
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusBadRequest)
			return
		}
		JSONResponse(w, exp, http.StatusCreated)
	default:
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
	}
}

// Experiment handles GET /api/experiments/{id}.
func (as *Server) Experiment(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
		return
	}
	uid := ctx.Get(r, "user_id").(int64)
	id, ok := parseExperimentId(mux.Vars(r)["id"])
	if !ok {
		JSONResponse(w, models.Response{Success: false, Message: "invalid experiment id"}, http.StatusBadRequest)
		return
	}
	exp, err := models.GetExperiment(uid, id)
	if err != nil {
		if err == models.ErrExperimentNotFound {
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusNotFound)
			return
		}
		JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
		return
	}
	JSONResponse(w, exp, http.StatusOK)
}

// ExperimentConclude handles POST /api/experiments/{id}/conclude.
func (as *Server) ExperimentConclude(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
		return
	}
	uid := ctx.Get(r, "user_id").(int64)
	id, ok := parseExperimentId(mux.Vars(r)["id"])
	if !ok {
		JSONResponse(w, models.Response{Success: false, Message: "invalid experiment id"}, http.StatusBadRequest)
		return
	}
	exp, err := models.ConcludeExperiment(uid, id)
	if err != nil {
		if err == models.ErrExperimentNotFound {
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusNotFound)
			return
		}
		JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
		return
	}
	JSONResponse(w, exp, http.StatusOK)
}

// ExperimentResults handles GET /api/experiments/{id}/results.
func (as *Server) ExperimentResults(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
		return
	}
	uid := ctx.Get(r, "user_id").(int64)
	id, ok := parseExperimentId(mux.Vars(r)["id"])
	if !ok {
		JSONResponse(w, models.Response{Success: false, Message: "invalid experiment id"}, http.StatusBadRequest)
		return
	}
	exp, err := models.GetExperiment(uid, id)
	if err != nil {
		if err == models.ErrExperimentNotFound {
			JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusNotFound)
			return
		}
		JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
		return
	}
	res, err := models.ComputeExperimentResults(exp)
	if err != nil {
		JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusInternalServerError)
		return
	}
	JSONResponse(w, res, http.StatusOK)
}

// parseExperimentId is a tiny wrapper that keeps the 400 branch
// out of the handlers above.
func parseExperimentId(raw string) (int64, bool) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}
