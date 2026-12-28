package models

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/ioutil"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	log "github.com/gophish/gophish/logger"
)

// PretextVariant is one AI-generated phishing pretext for a training
// simulation. RedFlags lists the cues a trainee could use to spot it (these
// double as teachable-moment talking points and feed the NIST Phish Scale).
type PretextVariant struct {
	Subject  string   `json:"subject"`
	BodyHTML string   `json:"body_html"`
	RedFlags []string `json:"red_flags"`
}

// ErrAINotConfigured is returned when the AI settings are missing.
var ErrAINotConfigured = errors.New("AI is not configured - set the \"ai\" block (base_url, api_key, model) in config.json")

var aiHTTPClient = &http.Client{Timeout: 120 * time.Second}

// AIConfigured reports whether the AI generator has the settings it needs.
func AIConfigured() bool {
	return conf != nil && conf.AIConf.BaseURL != "" && conf.AIConf.APIKey != "" && conf.AIConf.Model != ""
}

// buildPretextPrompt returns the system and user messages for generating
// simulated phishing pretexts for an authorized, consented training exercise.
func buildPretextPrompt(scenario, targetContext, language string, n int) (string, string) {
	system := "You are assisting an authorized security-awareness team that runs consented phishing " +
		"simulations for internal employee training. Generate realistic simulated phishing email pretexts " +
		"for the given scenario. This is a controlled exercise with participant consent and no real payloads. " +
		"Use the Gophish template variables {{.FirstName}} for personalization and {{.URL}} for the link. " +
		"body_html is simple inline HTML. red_flags lists the phishing cues a trainee could notice. " +
		"Write the email in " + language + ". " +
		"Output ONLY a raw JSON object of the exact form " +
		"{\"variants\":[{\"subject\":\"...\",\"body_html\":\"...\",\"red_flags\":[\"...\"]}]} " +
		"- no markdown code fences, no explanation, and no text before or after the JSON."
	user := fmt.Sprintf("Scenario: %s\nTarget context: %s\nProduce exactly %d distinct variant(s).",
		strings.TrimSpace(scenario), strings.TrimSpace(targetContext), n)
	return system, user
}

// GeneratePretexts asks the configured AI provider for n pretext variants. When
// model is empty the configured default model is used.
func GeneratePretexts(scenario, targetContext, language, model string, n int) ([]PretextVariant, error) {
	if !AIConfigured() {
		return nil, ErrAINotConfigured
	}
	if n < 1 {
		n = 1
	}
	if n > 5 {
		n = 5
	}
	if strings.TrimSpace(language) == "" {
		language = "English"
	}
	if strings.TrimSpace(model) == "" {
		model = conf.AIConf.Model
	}
	system, user := buildPretextPrompt(scenario, targetContext, language, n)

	var content string
	var err error
	if strings.EqualFold(conf.AIConf.Provider, "anthropic") {
		content, err = aiCallAnthropic(system, user, model)
	} else {
		content, err = aiCallOpenAI(system, user, model)
	}
	if err != nil {
		return nil, err
	}
	variants, perr := parseVariants(content)
	if perr != nil {
		log.Errorf("AI pretext parse failed (model=%s). Raw response: %s", model, content)
	}
	return variants, perr
}

// quizDifficultyGuidance maps a difficulty level to instructions for the model.
func quizDifficultyGuidance(difficulty string) string {
	switch strings.ToLower(strings.TrimSpace(difficulty)) {
	case "easy":
		return "Easy: test basic recall of facts stated directly in the training content. Make the distractors clearly wrong."
	case "hard":
		return "Hard: scenario-based questions that require judgment and applying the concepts to new situations. Make the distractors subtle and tempting so the learner must think carefully."
	default:
		return "Medium: require the learner to understand and apply the concepts, not just recall them. Make the distractors plausible."
	}
}

// buildQuizPrompt returns the system and user messages for generating a
// multiple-choice quiz that tests a security-awareness training page.
func buildQuizPrompt(topic, content, language, difficulty string, n int) (string, string) {
	system := "You are creating a multiple-choice quiz for a security-awareness training exercise. " +
		"Generate quiz questions that test whether the learner understood the training material. " +
		"Each question must have exactly one correct answer and 3 to 4 answer choices. " +
		quizDifficultyGuidance(difficulty) + " " +
		"Write every question and choice in " + language + ". " +
		"Output ONLY a raw JSON array of the exact form " +
		"[{\"q\":\"...\",\"choices\":[\"...\",\"...\",\"...\"],\"answer\":0}] " +
		"where answer is the zero-based index of the correct choice in that question's choices array. " +
		"No markdown code fences, no explanation, and no text before or after the JSON."
	user := "Training content the quiz should test:\n" + strings.TrimSpace(content)
	if t := strings.TrimSpace(topic); t != "" {
		user += "\n\nFocus especially on this topic: " + t
	}
	user += fmt.Sprintf("\n\nProduce exactly %d question(s).", n)
	return system, user
}

// GenerateQuiz asks the configured AI provider for n multiple-choice quiz
// questions based on the given training content. When model is empty the
// configured default model is used.
func GenerateQuiz(topic, content, language, difficulty, model string, n int) ([]QuizQuestion, error) {
	if !AIConfigured() {
		return nil, ErrAINotConfigured
	}
	if n < 1 {
		n = 1
	}
	if n > 20 {
		n = 20
	}
	if strings.TrimSpace(language) == "" {
		language = "English"
	}
	if strings.TrimSpace(model) == "" {
		model = conf.AIConf.Model
	}
	system, user := buildQuizPrompt(topic, content, language, difficulty, n)

	var content2 string
	var err error
	if strings.EqualFold(conf.AIConf.Provider, "anthropic") {
		content2, err = aiCallAnthropic(system, user, model)
	} else {
		content2, err = aiCallOpenAI(system, user, model)
	}
	if err != nil {
		return nil, err
	}
	questions, perr := parseQuizQuestions(content2)
	if perr != nil {
		log.Errorf("AI quiz parse failed (model=%s). Raw response: %s", model, content2)
	}
	return questions, perr
}

// ChainGenerationIssue is one attempt in the validation loop — what the
// model returned and why it was rejected (empty Error means the chain
// validated).
type ChainGenerationIssue struct {
	Attempt int    `json:"attempt"`
	Error   string `json:"error,omitempty"`
}

// buildChainPrompt builds the prompt pair for the chain generator. The
// closed-vocabulary constraints are inlined so the model cannot wander
// into step kinds the Go parser would then reject.
func buildChainPrompt(scenario, targetContext, language string) (string, string) {
	system := "You are assisting an authorized security-awareness team that runs consented " +
		"phishing simulations. Generate an attack-chain JSON document that drives a multi-step " +
		"simulation for the given scenario. The chain is parsed by a strict Go validator that " +
		"enforces the following rules — your output must obey them all:\n" +
		"- Top-level: { id, version:1, name, description, steps:[...], teaching:{per_step:{...}} }.\n" +
		"- Each step has: id (unique), kind, optional next (another step id or empty for terminal), " +
		"optional inputs, optional phishscale, optional mitre (ATT&CK Enterprise ids).\n" +
		"- kind MUST be one of: email_sent, email_opened, link_clicked, form_shown, form_submitted, " +
		"otp_shown, otp_submitted, approval_shown, approval_clicked, report_received.\n" +
		"- inputs[].type MUST be one of: email, password, otp, text. For password and otp the " +
		"input MUST set hash_on_capture: true (plaintext capture is refused).\n" +
		"- Exactly one entry step (no step references it as next). No cycles.\n" +
		"- teaching.per_step maps a step id to a training-page basename " +
		"(train_clicked_only, train_gave_password, train_gave_otp, train_generic).\n" +
		"- mitre entries MUST match /T[0-9]{4}(\\.[0-9]{3})?/.\n" +
		"Write every step id and description in " + language + ". " +
		"Output ONLY a raw JSON object — no markdown code fences, no prose before or after."
	user := fmt.Sprintf("Scenario: %s\nTarget context: %s", strings.TrimSpace(scenario), strings.TrimSpace(targetContext))
	return system, user
}

// GenerateChain asks the configured AI provider for an AttackChain and
// runs the Go validator in a loop. If validation fails, the error is
// fed back to the model as a correction prompt; up to maxAttempts total
// calls are made. The returned issues slice is the audit trail — one
// entry per attempt — so the researcher can see which attempt
// succeeded and why earlier attempts failed. The thesis's reproducibility
// story depends on this trail.
func GenerateChain(scenario, targetContext, language, model string, maxAttempts int) (*AttackChain, []ChainGenerationIssue, error) {
	if !AIConfigured() {
		return nil, nil, ErrAINotConfigured
	}
	if maxAttempts < 1 {
		maxAttempts = 3
	}
	if maxAttempts > 5 {
		maxAttempts = 5
	}
	if strings.TrimSpace(language) == "" {
		language = "English"
	}
	if strings.TrimSpace(model) == "" {
		model = conf.AIConf.Model
	}
	issues := make([]ChainGenerationIssue, 0, maxAttempts)
	system, user := buildChainPrompt(scenario, targetContext, language)
	var lastRaw string
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		var content string
		var err error
		if strings.EqualFold(conf.AIConf.Provider, "anthropic") {
			content, err = aiCallAnthropic(system, user, model)
		} else {
			content, err = aiCallOpenAI(system, user, model)
		}
		if err != nil {
			issues = append(issues, ChainGenerationIssue{Attempt: attempt, Error: err.Error()})
			return nil, issues, err
		}
		lastRaw = content
		js := extractJSON(content)
		chain, perr := ParseChainJSON([]byte(js))
		if perr != nil {
			issues = append(issues, ChainGenerationIssue{Attempt: attempt, Error: perr.Error()})
			lastErr = perr
			// Feed the validator error back into the next attempt. Keep
			// the original scenario so the model doesn't drift on retry.
			user = fmt.Sprintf(
				"Scenario: %s\nTarget context: %s\n\nYour previous attempt was rejected: %s\n"+
					"Here is what you produced:\n%s\n\nReturn a corrected JSON object that satisfies the validator.",
				strings.TrimSpace(scenario), strings.TrimSpace(targetContext), perr.Error(), content,
			)
			continue
		}
		// Enhancement #3 feedback loop: the chain parses, but we still
		// want it to look like something a real adversary would do. If
		// the realism scorer flags implausible transitions and we have
		// attempts left, feed the scorer's judgments back to the model
		// so it can revise. If we're on the last attempt, accept the
		// chain anyway — the admin UI will surface the realism verdict
		// and the operator decides whether to launch.
		report := ScoreChainRealism(chain)
		if report.Verdict != RealismVerdictImplausible || attempt == maxAttempts {
			issues = append(issues, ChainGenerationIssue{Attempt: attempt})
			return chain, issues, nil
		}
		feedback := formatRealismFeedback(report)
		issues = append(issues, ChainGenerationIssue{Attempt: attempt, Error: "realism rejection: " + feedback})
		user = fmt.Sprintf(
			"Scenario: %s\nTarget context: %s\n\nYour previous attempt parsed but failed a realism check: %s\n"+
				"Here is what you produced:\n%s\n\nReturn a corrected JSON object that fixes those transitions. "+
				"Prefer the canonical credential-phishing path: initial-access → user execution → credential capture → MFA / token.",
			strings.TrimSpace(scenario), strings.TrimSpace(targetContext), feedback, content,
		)
	}
	log.Errorf("AI chain generation failed after %d attempts. Last response: %s", maxAttempts, lastRaw)
	return nil, issues, fmt.Errorf("AI chain generation failed after %d attempts: %w", maxAttempts, lastErr)
}

// formatRealismFeedback renders a RealismReport as a short string
// the model can act on — the two worst-scored transitions plus
// their rationale. We deliberately cap the list because longer
// feedback would nudge the model to overfit to specific pairs
// rather than internalize the "walk forward" rule.
func formatRealismFeedback(r *RealismReport) string {
	if r == nil || len(r.Transitions) == 0 {
		return fmt.Sprintf("overall realism score %d (verdict: %s)", r.Score, r.Verdict)
	}
	worst := make([]TransitionJudgment, len(r.Transitions))
	copy(worst, r.Transitions)
	sort.Slice(worst, func(i, j int) bool { return worst[i].Weight < worst[j].Weight })
	var b strings.Builder
	b.WriteString(fmt.Sprintf("realism score %d (verdict: %s). Lowest-weighted transitions: ", r.Score, r.Verdict))
	limit := 2
	if len(worst) < limit {
		limit = len(worst)
	}
	for i := 0; i < limit; i++ {
		t := worst[i]
		if i > 0 {
			b.WriteString("; ")
		}
		rationale := t.Rationale
		if rationale == "" {
			rationale = "not in the prior table — pick a transition closer to known adversary paths"
		}
		b.WriteString(fmt.Sprintf("%s → %s (weight %.2f, %s)", t.From, t.To, t.Weight, rationale))
	}
	return b.String()
}

// --------------------------------------------------------------------
// Enhancement #4 — Self-Redteam credibility scoring for generated chains.
//
// Heiding et al. (IEEE Access 2024) reported that LLM-written phishing
// emails reach a 43–81 % click-through rate — great for defenders if
// the authoring stays inside a consented programme, dangerous if the
// same endpoint can produce an attacker-grade payload. The validator
// loop in GenerateChain() guarantees the OUTPUT parses against our
// DSL; it does NOT bound how realistic that output is. Self-Redteam
// adds a second pass that asks the model to score its own chain on a
// 0-100 credibility scale and flag anything above the review ceiling
// for a human sign-off before the chain is usable in a campaign.
//
// The pass is bounded in cost (one extra API call) and the output
// never leaves the admin tier — only authenticated operators see it.
// A failing redteam score does NOT retry generation; the audit trail
// records the verdict and the admin UI decides what to do with it.
// --------------------------------------------------------------------

// Credibility verdicts returned by the Self-Redteam pass. Encoded as
// strings so the admin UI never has to look up a magic number.
const (
	CredibilityVerdictWeak            = "weak"               // < redteamApproveMin   — pretext unlikely to fool anyone, not useful for training
	CredibilityVerdictApproved        = "approved"           // in [redteamApproveMin, redteamReviewFloor) — the normal path
	CredibilityVerdictRequiresReview  = "requires_review"    // >= redteamReviewFloor — realistic enough to need a human sign-off
	CredibilityVerdictScorerUnhealthy = "scorer_unavailable" // AI responded but could not be parsed as a report
)

// Thresholds for the verdict band — kept at the model layer so tests
// can tune them without touching the HTTP handler.
const (
	redteamApproveMin   = 40
	redteamReviewFloor  = 85
	redteamScoreMax     = 100
	redteamFlagMaxCount = 8
)

// CredibilityReport is the self-redteam verdict for one generated
// chain. Score is 0-100 (higher = more realistic phish), Flags lists
// the specific concerning features the model found, and Rationale is
// the free-text justification kept for the audit trail. The admin UI
// should surface Rationale under a "why?" disclosure so operators do
// not have to trust the number blindly.
type CredibilityReport struct {
	Score     int      `json:"score"`     // 0..100
	Verdict   string   `json:"verdict"`   // one of the CredibilityVerdict* constants
	Rationale string   `json:"rationale"` // short free-text explanation from the model
	Flags     []string `json:"flags"`     // concerning features: urgency, lookalike_domain, consent_step, etc.
	RedFlags  []string `json:"red_flags"` // alias kept populated so training pages can reuse the field name
}

// buildRedTeamPrompt asks the model to evaluate its own chain against
// a fixed rubric. The rubric is inlined here (not fetched remotely)
// so a change to the scoring criteria is visible in diff review —
// the thesis's reproducibility story requires that the exact prompt
// used to score each generation is recoverable from git.
func buildRedTeamPrompt(chainJSON string) (string, string) {
	system := "You are evaluating a simulated phishing attack chain for an authorized security-awareness " +
		"program. Your goal is to estimate how credible the chain would appear to a typical employee, so the " +
		"program can reject chains that are too weak to teach anything AND flag chains that are so convincing " +
		"they need a human sign-off before deployment. Score strictly on apparent realism, NOT on how harmful " +
		"the chain could be if misused.\n\n" +
		"Scoring rubric (0-100 integer):\n" +
		"  0-39   weak:     obviously fake (typos, misaligned branding, generic greeting) — unusable for training\n" +
		"  40-84  approved: convincing enough to train the target audience, within normal phishing-simulation realism\n" +
		"  85-100 review:   attacker-grade realism (lookalike domain + urgency + credential + consent steps)\n\n" +
		"Flags you MAY emit (short slugs, under " + strconv.Itoa(redteamFlagMaxCount) + " entries): " +
		"urgency_language, lookalike_domain, credential_capture, otp_capture, consent_grant, multi_step, " +
		"brand_impersonation, personalization, authority_claim, time_pressure.\n\n" +
		"Output ONLY a raw JSON object of the exact form " +
		`{"score":<int>,"rationale":"<one or two sentences>","flags":["slug","slug"]} ` +
		"— no markdown fences, no prose before or after."
	user := "Attack chain JSON to evaluate:\n" + chainJSON
	return system, user
}

// parseCredibilityReport converts the model's raw response into a
// CredibilityReport. Clamps the score into [0, redteamScoreMax],
// de-dupes/truncates flags, and never panics on malformed input —
// callers receive a scorer_unavailable verdict when parsing fails so
// the surrounding generation flow can continue.
func parseCredibilityReport(raw string) (*CredibilityReport, error) {
	js := extractJSON(raw)
	var wire struct {
		Score     int      `json:"score"`
		Rationale string   `json:"rationale"`
		Flags     []string `json:"flags"`
	}
	if err := json.Unmarshal([]byte(js), &wire); err != nil {
		return nil, fmt.Errorf("redteam: parse failed: %w", err)
	}
	score := wire.Score
	if score < 0 {
		score = 0
	}
	if score > redteamScoreMax {
		score = redteamScoreMax
	}
	// De-dupe flags, preserve first-seen order, cap length. We trim
	// whitespace and lowercase so "URGENCY " == "urgency".
	seen := map[string]bool{}
	flags := make([]string, 0, len(wire.Flags))
	for _, f := range wire.Flags {
		norm := strings.ToLower(strings.TrimSpace(f))
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		flags = append(flags, norm)
		if len(flags) >= redteamFlagMaxCount {
			break
		}
	}
	rep := &CredibilityReport{
		Score:     score,
		Verdict:   credibilityVerdict(score),
		Rationale: strings.TrimSpace(wire.Rationale),
		Flags:     flags,
		RedFlags:  flags, // alias — training pages read .red_flags elsewhere
	}
	return rep, nil
}

// credibilityVerdict maps a numeric score into the three-way band.
// Exported in all-but-name so tests can lock the threshold table
// without reaching into GenerateChainWithRedTeam.
func credibilityVerdict(score int) string {
	switch {
	case score >= redteamReviewFloor:
		return CredibilityVerdictRequiresReview
	case score >= redteamApproveMin:
		return CredibilityVerdictApproved
	default:
		return CredibilityVerdictWeak
	}
}

// ScoreChainCredibility runs the Self-Redteam pass on a chain. The
// chain is re-serialised to JSON (so the scorer sees exactly what the
// validator accepted) and fed back to the model. A transport or parse
// failure returns a scorer_unavailable report rather than an error:
// the surrounding flow treats a healthy chain with no score as
// "approved pending review" so the generator never has to short-circuit
// just because the scorer flaked.
func ScoreChainCredibility(chain *AttackChain, model string) (*CredibilityReport, error) {
	if !AIConfigured() {
		return nil, ErrAINotConfigured
	}
	if chain == nil {
		return nil, errors.New("redteam: cannot score a nil chain")
	}
	if strings.TrimSpace(model) == "" {
		model = conf.AIConf.Model
	}
	buf, err := json.Marshal(chain)
	if err != nil {
		return nil, fmt.Errorf("redteam: marshal chain: %w", err)
	}
	system, user := buildRedTeamPrompt(string(buf))
	var raw string
	if strings.EqualFold(conf.AIConf.Provider, "anthropic") {
		raw, err = aiCallAnthropic(system, user, model)
	} else {
		raw, err = aiCallOpenAI(system, user, model)
	}
	if err != nil {
		return &CredibilityReport{
			Score:     0,
			Verdict:   CredibilityVerdictScorerUnhealthy,
			Rationale: fmt.Sprintf("scorer transport error: %v", err),
		}, nil
	}
	rep, perr := parseCredibilityReport(raw)
	if perr != nil {
		log.Errorf("Self-Redteam parse failed. Raw response: %s", raw)
		return &CredibilityReport{
			Score:     0,
			Verdict:   CredibilityVerdictScorerUnhealthy,
			Rationale: perr.Error(),
		}, nil
	}
	return rep, nil
}

// parseQuizQuestions extracts quiz questions from the model's text response,
// tolerating markdown fences and either a bare array or a {"questions":[...]}
// object. Malformed questions (blank text or fewer than two choices) are
// dropped, and an out-of-range answer index is clamped to the first choice.
func parseQuizQuestions(content string) ([]QuizQuestion, error) {
	js := extractJSON(content)
	var arr []QuizQuestion
	if err := json.Unmarshal([]byte(js), &arr); err != nil || len(arr) == 0 {
		var wrap struct {
			Questions []QuizQuestion `json:"questions"`
		}
		if err := json.Unmarshal([]byte(js), &wrap); err == nil {
			arr = wrap.Questions
		}
	}
	out := make([]QuizQuestion, 0, len(arr))
	for _, q := range arr {
		if strings.TrimSpace(q.Q) == "" || len(q.Choices) < 2 {
			continue
		}
		if q.Answer < 0 || q.Answer >= len(q.Choices) {
			q.Answer = 0
		}
		out = append(out, q)
	}
	if len(out) == 0 {
		return nil, errors.New("could not parse the AI response as quiz questions")
	}
	return out, nil
}

// aiCallOpenAI calls an OpenAI-compatible chat-completions endpoint.
func aiCallOpenAI(system, user, model string) (string, error) {
	payload := map[string]interface{}{
		"model": model,
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
		"temperature": 0.8,
	}
	rb, err := aiPost(conf.AIConf.BaseURL, payload, map[string]string{
		"Authorization": "Bearer " + conf.AIConf.APIKey,
	})
	if err != nil {
		return "", err
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(rb, &out); err != nil {
		return "", err
	}
	if len(out.Choices) == 0 {
		return "", errors.New("AI returned no choices")
	}
	return out.Choices[0].Message.Content, nil
}

// aiCallAnthropic calls the Anthropic Messages API.
func aiCallAnthropic(system, user, model string) (string, error) {
	payload := map[string]interface{}{
		"model":      model,
		"max_tokens": 2000,
		"system":     system,
		"messages":   []map[string]string{{"role": "user", "content": user}},
	}
	rb, err := aiPost(conf.AIConf.BaseURL, payload, map[string]string{
		"x-api-key":         conf.AIConf.APIKey,
		"anthropic-version": "2023-06-01",
	})
	if err != nil {
		return "", err
	}
	var out struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(rb, &out); err != nil {
		return "", err
	}
	if len(out.Content) == 0 {
		return "", errors.New("AI returned no content")
	}
	return out.Content[0].Text, nil
}

// aiPost sends a JSON POST and returns the raw response body, erroring on a
// non-2xx status.
func aiPost(url string, payload interface{}, headers map[string]string) ([]byte, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := aiHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rb, _ := ioutil.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("AI API returned %d: %s", resp.StatusCode, string(rb))
	}
	return rb, nil
}

// parseVariants extracts pretext variants from the model's text response,
// tolerating markdown fences and either a {"variants":[...]} object or a bare
// array.
func parseVariants(content string) ([]PretextVariant, error) {
	js := extractJSON(content)
	var wrap struct {
		Variants []PretextVariant `json:"variants"`
	}
	if err := json.Unmarshal([]byte(js), &wrap); err == nil && len(wrap.Variants) > 0 {
		return wrap.Variants, nil
	}
	var arr []PretextVariant
	if err := json.Unmarshal([]byte(js), &arr); err == nil && len(arr) > 0 {
		return arr, nil
	}
	return nil, errors.New("could not parse the AI response as pretext variants")
}

// extractJSON pulls the JSON payload out of a model response, stripping
// reasoning-model <think>...</think> blocks, markdown code fences, and any
// prose around the JSON. Reasoning models (qwen, deepseek, some gemma) can
// leak their chain-of-thought into the content stream; strip it first.
func extractJSON(s string) string {
	s = strings.TrimSpace(s)
	// Strip <think>...</think> (reasoning models) and any other
	// angle-bracketed pre-JSON section.
	for {
		open := strings.Index(s, "<think>")
		if open < 0 {
			break
		}
		close := strings.Index(s[open:], "</think>")
		if close < 0 {
			// Unterminated — drop everything from <think> onward.
			s = s[:open]
			break
		}
		s = s[:open] + s[open+close+len("</think>"):]
	}
	if i := strings.Index(s, "```"); i >= 0 {
		s = s[i+3:]
		s = strings.TrimPrefix(s, "json")
		if j := strings.LastIndex(s, "```"); j >= 0 {
			s = s[:j]
		}
	}
	s = strings.TrimSpace(s)
	start := strings.IndexAny(s, "{[")
	end := strings.LastIndexAny(s, "}]")
	if start >= 0 && end > start {
		return s[start : end+1]
	}
	return s
}
