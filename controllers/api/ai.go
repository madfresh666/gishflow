package api

import (
	"encoding/json"
	"net/http"

	"github.com/gorilla/mux"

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
//
// Credibility carries the Self-Redteam verdict for a chain that
// validated (Enhancement #4). Nil when the chain could not be
// produced or when scoring was intentionally disabled by the caller.
// The admin UI MUST render Credibility.Verdict prominently when it
// equals CredibilityVerdictRequiresReview so a near-attacker-grade
// chain cannot be launched in a campaign without an explicit human
// sign-off.
type aiChainResponse struct {
	Chain       *models.AttackChain           `json:"chain,omitempty"`
	Issues      []models.ChainGenerationIssue `json:"issues"`
	Credibility *models.CredibilityReport     `json:"credibility,omitempty"`
	Realism     *models.RealismReport         `json:"realism,omitempty"`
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
	// Enhancement #4 (Self-Redteam): a chain that passed the DSL
	// validator still needs a realism check so the endpoint cannot
	// be misused to generate attacker-grade payloads for free. A
	// scorer failure is tolerated — the chain still returns, but
	// the verdict reads "scorer_unavailable" so the UI can downgrade
	// its auto-launch controls accordingly.
	cred, cerr := models.ScoreChainCredibility(chain, req.Model)
	// Enhancement #3: the structural realism check is cheap, offline,
	// and does not depend on the LLM — so we run it regardless of
	// whether the credibility scorer succeeded. Admins who review a
	// chain with a "scorer_unavailable" credibility verdict still
	// get the realism signal to decide whether to launch.
	realism := models.ScoreChainRealism(chain)
	if cerr != nil {
		JSONResponse(w, aiChainResponse{Chain: chain, Issues: issues, Realism: realism}, http.StatusOK)
		return
	}
	JSONResponse(w, aiChainResponse{Chain: chain, Issues: issues, Credibility: cred, Realism: realism}, http.StatusOK)
}

// ChainRealism scores an existing chain's technique transitions
// against the frozen ATT&CK prior table (Enhancement #3). Accepts
// the chain id as a path parameter so the admin UI can audit any
// hand-crafted or imported chain, not just the AI-generated one.
func (as *Server) ChainRealism(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
		return
	}
	vars := mux.Vars(r)
	id := vars["id"]
	if id == "" {
		JSONResponse(w, models.Response{Success: false, Message: "Missing chain id"}, http.StatusBadRequest)
		return
	}
	chain := models.GetChain(id)
	if chain == nil {
		JSONResponse(w, models.Response{Success: false, Message: "Chain not found"}, http.StatusNotFound)
		return
	}
	JSONResponse(w, models.ScoreChainRealism(chain), http.StatusOK)
}

// RealismPriors returns the frozen ATT&CK prior table so admins
// (and thesis reviewers) can audit the knowledge base the realism
// scorer uses.
func (as *Server) RealismPriors(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
		return
	}
	JSONResponse(w, models.RealismPriors(), http.StatusOK)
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
