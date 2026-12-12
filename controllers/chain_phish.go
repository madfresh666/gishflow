package controllers

// chain_phish.go is Week 3 of the thesis implementation plan. It serves
// the victim-facing pages of a multi-step attack chain under the /chain/
// URL space. The legacy phishing endpoints (`/{rid}/track`,
// `/{path:.*}`, `/report`) are untouched — a campaign without a ChainId
// never reaches these handlers and behaves exactly as before, so the
// evaluation's control arm is unaffected.
//
// The design keeps template rendering simple: chain templates live as
// files on disk under templates/chain/, not in the database table that
// backs the legacy Page/Template models. This is deliberate for the
// thesis — the treatment arm's templates must be reproducible across
// participants, so they version with the source tree rather than with
// per-user admin edits.

import (
	"html/template"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	log "github.com/gophish/gophish/logger"
	"github.com/gophish/gophish/models"
	"github.com/gorilla/mux"
)

const (
	chainTemplatesDir = "templates/chain"

	// Step ids are fixed by the DSL vocabulary in models/attack_chain.go.
	// They are repeated as string constants here so handler code reads
	// without importing the models package for a value.
	chainStepLinkClicked   = "link_clicked"
	chainStepFormSubmitted = "form_submitted"
	chainStepOTPSubmitted  = "otp_submitted"
)

// chainRenderContext is the view-model passed to every chain template.
// Kept deliberately small so templates stay testable on their own.
type chainRenderContext struct {
	RId        string
	Email      string
	FirstName  string
	LastName   string
	ChainId    string
	TerminalId string          // last step the victim reached — used by training pages
	Quiz       *chainQuizView  // optional quiz block for the current training page
	QuizResult *chainQuizResVM // populated after the quiz is submitted (GET post-redirect)
}

// chainQuizView exposes the quiz safely to templates. Correct is NOT
// included — training pages reveal the answer only after submission so
// a victim can't see it in the page source.
type chainQuizView struct {
	Question string
	Choices  []string
	StepId   string
}

// chainQuizResVM is the post-submit feedback: whether the answer was
// right plus the reveal text for the correct choice.
type chainQuizResVM struct {
	Correct    bool
	CorrectIdx int
	Correctly  string // display text of the correct answer
}

// ChainLoginHandler serves GET and POST at /chain/{rid}/login. On GET it
// records the link_clicked step and renders the login form. On POST it
// records the form_submitted step with the hashed password and either
// redirects to the OTP page (if the chain declares one) or to the
// training page.
func (ps *PhishingServer) ChainLoginHandler(w http.ResponseWriter, r *http.Request) {
	rid := mux.Vars(r)["rid"]
	result, campaign, chain, ok := resolveChainContext(w, r, rid)
	if !ok {
		return
	}

	state, err := models.GetOrCreateChainState(campaign.Id, result.Id, chain)
	if err != nil {
		log.Error(err)
		http.Error(w, "chain init failed", http.StatusInternalServerError)
		return
	}

	switch r.Method {
	case http.MethodGet:
		// Entry into the chain's landing page is the link_clicked step.
		// Advance() is idempotent on re-visits; ErrRegressionBlocked is
		// surfaced as a log line rather than a user-visible failure so
		// a victim who navigates back doesn't see an error page.
		if advErr := state.Advance(chain, chainStepLinkClicked, nil); advErr != nil {
			if advErr != models.ErrRegressionBlocked {
				log.Error(advErr)
			}
		}
		renderChainTemplate(w, "login.html", result, chain, state)
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			log.Error(err)
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		inputs := map[string]string{
			"username": r.Form.Get("username"),
			"password": r.Form.Get("password"),
		}
		if advErr := state.Advance(chain, chainStepFormSubmitted, inputs); advErr != nil {
			if advErr != models.ErrRegressionBlocked {
				log.Error(advErr)
			}
		}
		if chainHasStep(chain, chainStepOTPSubmitted) {
			http.Redirect(w, r, "/chain/"+rid+"/otp", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/chain/"+rid+"/training", http.StatusSeeOther)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// ChainOTPHandler serves GET and POST at /chain/{rid}/otp. On POST it
// records the otp_submitted step with the hashed code and redirects to
// training. A victim arriving by GET without having submitted the login
// step first is still allowed to see the form — v1 of the chain DSL
// guarantees chain is a DAG but doesn't require predecessor-check at
// the handler layer, because Advance() enforces monotonic progression.
func (ps *PhishingServer) ChainOTPHandler(w http.ResponseWriter, r *http.Request) {
	rid := mux.Vars(r)["rid"]
	result, campaign, chain, ok := resolveChainContext(w, r, rid)
	if !ok {
		return
	}
	state, err := models.GetOrCreateChainState(campaign.Id, result.Id, chain)
	if err != nil {
		log.Error(err)
		http.Error(w, "chain init failed", http.StatusInternalServerError)
		return
	}

	switch r.Method {
	case http.MethodGet:
		renderChainTemplate(w, "otp.html", result, chain, state)
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			log.Error(err)
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		inputs := map[string]string{"code": r.Form.Get("code")}
		if advErr := state.Advance(chain, chainStepOTPSubmitted, inputs); advErr != nil {
			if advErr != models.ErrRegressionBlocked {
				log.Error(advErr)
			}
		}
		http.Redirect(w, r, "/chain/"+rid+"/training", http.StatusSeeOther)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// ChainTrainingHandler serves /chain/{rid}/training. It selects the
// teachable-moment template based on the victim's terminal step
// (chain.Teaching.PerStep), falling back to a generic page if the chain
// does not name one for the step. This is the context-aware training
// described in design doc section 3.3.
func (ps *PhishingServer) ChainTrainingHandler(w http.ResponseWriter, r *http.Request) {
	rid := mux.Vars(r)["rid"]
	result, campaign, chain, ok := resolveChainContext(w, r, rid)
	if !ok {
		return
	}
	state, err := models.GetOrCreateChainState(campaign.Id, result.Id, chain)
	if err != nil {
		log.Error(err)
		http.Error(w, "chain init failed", http.StatusInternalServerError)
		return
	}

	// pickTrainingTemplate maps the victim's current step to one of the
	// bundled training templates. The DSL's teaching.per_step can point
	// at any of these by the file's basename.
	tmpl := pickTrainingTemplate(chain, state.CurrentStep)
	renderChainTemplate(w, tmpl, result, chain, state)
}

// ChainQuizSubmitHandler handles POST /chain/{rid}/training/quiz: the
// victim submits one multiple-choice answer. The answer is recorded on
// the ChainState and the handler re-renders the training page with the
// correctness feedback. A step without a declared quiz, or a choice out
// of range, returns 400 so a crafted POST can't push garbage into the
// analytics table.
func (ps *PhishingServer) ChainQuizSubmitHandler(w http.ResponseWriter, r *http.Request) {
	rid := mux.Vars(r)["rid"]
	result, campaign, chain, ok := resolveChainContext(w, r, rid)
	if !ok {
		return
	}
	state, err := models.GetOrCreateChainState(campaign.Id, result.Id, chain)
	if err != nil {
		log.Error(err)
		http.Error(w, "chain init failed", http.StatusInternalServerError)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	choice, cerr := strconv.Atoi(r.Form.Get("choice"))
	if cerr != nil {
		http.Error(w, "bad choice", http.StatusBadRequest)
		return
	}
	if err := state.RecordQuizAnswer(chain, state.CurrentStep, choice); err != nil {
		log.Error(err)
		http.Error(w, "quiz rejected", http.StatusBadRequest)
		return
	}
	// Re-render the same training page with the feedback in-place.
	tmpl := pickTrainingTemplate(chain, state.CurrentStep)
	renderChainTemplate(w, tmpl, result, chain, state)
}

// pickTrainingTemplate chooses a training-template filename for the step
// the victim stopped at. It prefers the chain's declared mapping; if no
// mapping is present, it falls back to the generic training page.
func pickTrainingTemplate(chain *models.AttackChain, terminalStep string) string {
	if mapped, ok := chain.Teaching.PerStep[terminalStep]; ok {
		return mapped + ".html"
	}
	switch terminalStep {
	case chainStepOTPSubmitted:
		return "train_gave_otp.html"
	case chainStepFormSubmitted:
		return "train_gave_password.html"
	case chainStepLinkClicked:
		return "train_clicked_only.html"
	}
	return "train_generic.html"
}

// chainHasStep reports whether the chain declares a step of the given
// kind anywhere in its graph. Used by the login handler to decide
// whether to route through the OTP page.
func chainHasStep(chain *models.AttackChain, kind string) bool {
	for _, s := range chain.Steps {
		if string(s.Kind) == kind {
			return true
		}
	}
	return false
}

// resolveChainContext does the shared loading each chain handler needs:
// look up the result by rid, verify the campaign uses a chain, and fetch
// the chain from the registry. Any failure writes an HTTP response and
// returns ok=false so the caller just returns.
func resolveChainContext(w http.ResponseWriter, r *http.Request, rid string) (models.Result, models.Campaign, *models.AttackChain, bool) {
	if rid == "" {
		http.NotFound(w, r)
		return models.Result{}, models.Campaign{}, nil, false
	}
	result, err := models.GetResult(rid)
	if err != nil {
		http.NotFound(w, r)
		return models.Result{}, models.Campaign{}, nil, false
	}
	campaign, err := models.GetCampaign(result.CampaignId, result.UserId)
	if err != nil {
		http.NotFound(w, r)
		return models.Result{}, models.Campaign{}, nil, false
	}
	if campaign.ChainId == "" {
		http.NotFound(w, r)
		return models.Result{}, models.Campaign{}, nil, false
	}
	chain := models.GetChain(campaign.ChainId)
	if chain == nil {
		log.Errorf("chain %q referenced by campaign %d is not loaded", campaign.ChainId, campaign.Id)
		http.Error(w, "chain not loaded", http.StatusInternalServerError)
		return models.Result{}, models.Campaign{}, nil, false
	}
	return result, campaign, chain, true
}

// chainTemplateCache holds parsed html/template.Templates keyed by file
// name. Chain templates are small, fixed in number, and change only on
// deploy, so parsing them once at first use is both safe and fast.
var chainTemplateCache = map[string]*template.Template{}

// renderChainTemplate loads and executes a chain template. If the file
// is missing the handler returns a 500 so a misconfigured deploy fails
// loudly rather than silently serving a half-finished page.
func renderChainTemplate(w http.ResponseWriter, name string, result models.Result, chain *models.AttackChain, state *models.ChainState) {
	tmpl, err := loadChainTemplate(name)
	if err != nil {
		log.Error(err)
		http.Error(w, "template missing: "+name, http.StatusInternalServerError)
		return
	}
	ctx := chainRenderContext{
		RId:        result.RId,
		Email:      result.Email,
		FirstName:  result.FirstName,
		LastName:   result.LastName,
		ChainId:    chain.Id,
		TerminalId: state.CurrentStep,
	}
	// If the step the victim stopped at declares a quiz, expose it to
	// the training template. The correct answer is omitted from the
	// quiz view — only RecordQuizAnswer inspects it — so page source
	// never reveals it.
	if step := chain.StepById(state.CurrentStep); step != nil && step.Quiz != nil {
		ctx.Quiz = &chainQuizView{
			Question: step.Quiz.Question,
			Choices:  step.Quiz.Choices,
			StepId:   step.Id,
		}
		if ans, ok := state.QuizAnswers[state.CurrentStep]; ok && step.Quiz.Correct < len(step.Quiz.Choices) {
			ctx.QuizResult = &chainQuizResVM{
				Correct:    ans.Correct,
				CorrectIdx: step.Quiz.Correct,
				Correctly:  step.Quiz.Choices[step.Quiz.Correct],
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.Execute(w, ctx); err != nil {
		log.Error(err)
	}
}

// loadChainTemplate reads and parses a chain template file, caching it.
// The file lookup is restricted to the chainTemplatesDir so a crafted
// name cannot escape via "../".
func loadChainTemplate(name string) (*template.Template, error) {
	if strings.Contains(name, "/") || strings.Contains(name, "\\") || strings.Contains(name, "..") {
		return nil, errChainTemplateBadName
	}
	if t, ok := chainTemplateCache[name]; ok {
		return t, nil
	}
	p := filepath.Join(chainTemplatesDir, name)
	t, err := template.ParseFiles(p)
	if err != nil {
		return nil, err
	}
	chainTemplateCache[name] = t
	return t, nil
}

var errChainTemplateBadName = &chainTemplateError{msg: "bad template name"}

type chainTemplateError struct{ msg string }

func (e *chainTemplateError) Error() string { return e.msg }
