package api

import (
	"encoding/json"
	"net/http"

	"github.com/gophish/gophish/models"
)

// aiPretextRequest is the body posted to /api/ai/pretext.
type aiPretextRequest struct {
	Scenario string `json:"scenario"`
	Context  string `json:"context"`
	Language string `json:"language"`
	Model    string `json:"model"`
	Count    int    `json:"count"`
}

// AIPretext generates simulated phishing pretext variants with the configured
// AI provider.
func (as *Server) AIPretext(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
		return
	}
	if !models.AIConfigured() {
		JSONResponse(w, models.Response{Success: false, Message: models.ErrAINotConfigured.Error()}, http.StatusServiceUnavailable)
		return
	}
	var req aiPretextRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		JSONResponse(w, models.Response{Success: false, Message: "Invalid request"}, http.StatusBadRequest)
		return
	}
	if req.Count == 0 {
		req.Count = 3
	}
	variants, err := models.GeneratePretexts(req.Scenario, req.Context, req.Language, req.Model, req.Count)
	if err != nil {
		JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusBadGateway)
		return
	}
	JSONResponse(w, variants, http.StatusOK)
}

// aiChainRequest is the body posted to /api/ai/chain.
type aiChainRequest struct {
	Scenario    string `json:"scenario"`
	Context     string `json:"context"`
	Language    string `json:"language"`
	Model       string `json:"model"`
	MaxAttempts int    `json:"max_attempts"`
}

// aiChainResponse wraps the generated chain with the validator audit
// trail — one entry per attempt the loop made. The researcher sees
// which attempt converged; a failing run returns the trail too so the
// failure mode is auditable.
type aiChainResponse struct {
	Chain  *models.AttackChain           `json:"chain,omitempty"`
	Issues []models.ChainGenerationIssue `json:"issues"`
}

// AIChain generates an attack-chain JSON document via the configured AI
// provider, running the Go validator in a loop with corrections fed
// back to the model until the chain parses or max_attempts is hit.
func (as *Server) AIChain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
		return
	}
	if !models.AIConfigured() {
		JSONResponse(w, models.Response{Success: false, Message: models.ErrAINotConfigured.Error()}, http.StatusServiceUnavailable)
		return
	}
	var req aiChainRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		JSONResponse(w, models.Response{Success: false, Message: "Invalid request"}, http.StatusBadRequest)
		return
	}
	chain, issues, err := models.GenerateChain(req.Scenario, req.Context, req.Language, req.Model, req.MaxAttempts)
	if err != nil {
		// 422 so the admin UI can still render the audit trail in the
		// failure case — this is not an upstream error, it is the
		// validator refusing the model's output.
		JSONResponse(w, aiChainResponse{Issues: issues}, http.StatusUnprocessableEntity)
		return
	}
	JSONResponse(w, aiChainResponse{Chain: chain, Issues: issues}, http.StatusOK)
}

// aiQuizRequest is the body posted to /api/ai/quiz.
type aiQuizRequest struct {
	Topic      string `json:"topic"`
	Content    string `json:"content"`
	Language   string `json:"language"`
	Difficulty string `json:"difficulty"`
	Model      string `json:"model"`
	Count      int    `json:"count"`
}

// AIQuiz generates multiple-choice quiz questions for a training page with the
// configured AI provider.
func (as *Server) AIQuiz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
		return
	}
	if !models.AIConfigured() {
		JSONResponse(w, models.Response{Success: false, Message: models.ErrAINotConfigured.Error()}, http.StatusServiceUnavailable)
		return
	}
	var req aiQuizRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		JSONResponse(w, models.Response{Success: false, Message: "Invalid request"}, http.StatusBadRequest)
		return
	}
	if req.Count == 0 {
		req.Count = 5
	}
	questions, err := models.GenerateQuiz(req.Topic, req.Content, req.Language, req.Difficulty, req.Model, req.Count)
	if err != nil {
		JSONResponse(w, models.Response{Success: false, Message: err.Error()}, http.StatusBadGateway)
		return
	}
	JSONResponse(w, questions, http.StatusOK)
}
