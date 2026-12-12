package models

// chain_state.go is Week 2 of the thesis implementation plan — the
// per-victim state machine that advances through an AttackChain.
// See doc/thesis/multistep-chain-design.md section 5.3.
//
// The design keeps the legacy linear funnel in Result.Status intact:
// when a chain advances, ChainState.CurrentStep is the ground truth and
// Result.Status is mirrored to it only for backward compatibility with
// existing dashboards. Campaigns that do not set a ChainId use neither
// table and behave exactly as before.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// StepRecord is one appended entry in a ChainState's history. Inputs are
// stored post-hash for sensitive fields; the parser guarantees that
// InputPassword and InputOTP both set HashOnCapture=true (see Validate()
// in attack_chain.go) so no plaintext secret can enter this struct.
type StepRecord struct {
	StepId    string            `json:"step_id"`
	ReachedAt time.Time         `json:"reached_at"`
	Inputs    map[string]string `json:"inputs,omitempty"`
}

// QuizAnswer records one captured training-page quiz response. Choice
// is the 0-indexed option the victim picked; Correct is pre-computed
// at submit time against the chain's declared correct index so the
// analytics endpoint does not need the chain file to roll up the
// answer rate.
type QuizAnswer struct {
	Choice     int       `json:"choice"`
	Correct    bool      `json:"correct"`
	AnsweredAt time.Time `json:"answered_at"`
}

// ChainState is the gorm model for the per-victim state machine. The
// steps log is serialised as JSON in the StepsReached column rather than
// a child table; v1 analytics never queries inside the log so a single
// column keeps the schema simple. If future analytics need indexed step
// queries we can split StepRecord into its own table in a later migration.
type ChainState struct {
	Id           int64     `json:"id" gorm:"column:id;primary_key"`
	CampaignId   int64     `json:"campaign_id"`
	ResultId     int64     `json:"result_id"`
	ChainId      string    `json:"chain_id"`
	CurrentStep  string    `json:"current_step"`
	StepsReached string    `json:"-" gorm:"column:steps_reached"`
	QuizAnswersJ string    `json:"-" gorm:"column:quiz_answers"`
	StartedAt    time.Time `json:"started_at"`
	UpdatedAt    time.Time `json:"updated_at"`

	// StepsList is the decoded form of StepsReached. It is populated by
	// LoadSteps() and is gorm-ignored so callers don't accidentally
	// round-trip stale data back to the DB.
	StepsList []StepRecord `json:"steps_reached" gorm:"-"`

	// QuizAnswers is the decoded form of QuizAnswersJ, keyed by step id.
	// Populated by LoadSteps() alongside StepsList.
	QuizAnswers map[string]QuizAnswer `json:"quiz_answers,omitempty" gorm:"-"`
}

// TableName tells gorm which table this struct maps to.
func (ChainState) TableName() string { return "chain_states" }

// ErrStepNotInChain is returned by Advance() when a caller asks the state
// machine to move to a step the chain does not define. It is a programmer
// error rather than a user error; the controller layer should guard
// against it before calling Advance.
var ErrStepNotInChain = errors.New("chain_state: step not in chain")

// ErrRegressionBlocked is returned when Advance() is called with a step
// that the victim has already passed. Advancement is monotonic (see the
// design doc section 5.3); the legacy HandleEmailOpened exhibits the same
// anti-regression behaviour on Result.Status.
var ErrRegressionBlocked = errors.New("chain_state: cannot regress to an earlier step")

// GetOrCreateChainState returns the existing ChainState for the given
// result, or creates one positioned at the chain's entry step. The row
// is unique per result_id (UNIQUE INDEX on chain_states.result_id) so
// concurrent callers racing on the same victim converge to one row.
func GetOrCreateChainState(campaignID, resultID int64, chain *AttackChain) (*ChainState, error) {
	if chain == nil {
		return nil, errors.New("chain_state: chain is nil")
	}
	cs := ChainState{}
	err := db.Where("result_id = ?", resultID).First(&cs).Error
	if err == nil {
		if lerr := cs.LoadSteps(); lerr != nil {
			return nil, lerr
		}
		return &cs, nil
	}
	entry := chain.EntryStep()
	if entry == nil {
		return nil, errors.New("chain_state: chain has no entry step")
	}
	now := time.Now().UTC()
	cs = ChainState{
		CampaignId:  campaignID,
		ResultId:    resultID,
		ChainId:     chain.Id,
		CurrentStep: entry.Id,
		StartedAt:   now,
		UpdatedAt:   now,
	}
	first := StepRecord{StepId: entry.Id, ReachedAt: now}
	if err := cs.appendStep(first); err != nil {
		return nil, err
	}
	if err := db.Create(&cs).Error; err != nil {
		return nil, err
	}
	return &cs, nil
}

// LoadSteps hydrates StepsList from the JSON-encoded StepsReached column
// and QuizAnswers from the quiz_answers column. Safe to call on a
// freshly-fetched row or on an empty new row (empty values decode to
// nil maps/slices).
func (cs *ChainState) LoadSteps() error {
	if cs.StepsReached == "" {
		cs.StepsList = nil
	} else {
		var out []StepRecord
		if err := json.Unmarshal([]byte(cs.StepsReached), &out); err != nil {
			return fmt.Errorf("chain_state: decode steps_reached: %w", err)
		}
		cs.StepsList = out
	}
	if cs.QuizAnswersJ == "" {
		cs.QuizAnswers = nil
		return nil
	}
	var qa map[string]QuizAnswer
	if err := json.Unmarshal([]byte(cs.QuizAnswersJ), &qa); err != nil {
		return fmt.Errorf("chain_state: decode quiz_answers: %w", err)
	}
	cs.QuizAnswers = qa
	return nil
}

// RecordQuizAnswer stores a victim's quiz response for the given step,
// pre-computing correctness against the chain's declared answer. A
// repeat submission for the same step overwrites the earlier answer so
// the analytics reflect the victim's final attempt. Returns an error
// when the step has no quiz — callers should check the chain before
// serving the form.
func (cs *ChainState) RecordQuizAnswer(chain *AttackChain, stepId string, choice int) error {
	if chain == nil {
		return errors.New("chain_state: chain is nil")
	}
	step := chain.StepById(stepId)
	if step == nil {
		return ErrStepNotInChain
	}
	if step.Quiz == nil {
		return fmt.Errorf("chain_state: step %q has no quiz", stepId)
	}
	if choice < 0 || choice >= len(step.Quiz.Choices) {
		return fmt.Errorf("chain_state: step %q quiz choice %d out of range", stepId, choice)
	}
	if cs.QuizAnswers == nil {
		cs.QuizAnswers = map[string]QuizAnswer{}
	}
	cs.QuizAnswers[stepId] = QuizAnswer{
		Choice:     choice,
		Correct:    choice == step.Quiz.Correct,
		AnsweredAt: time.Now().UTC(),
	}
	raw, err := json.Marshal(cs.QuizAnswers)
	if err != nil {
		return fmt.Errorf("chain_state: encode quiz_answers: %w", err)
	}
	cs.QuizAnswersJ = string(raw)
	cs.UpdatedAt = time.Now().UTC()
	return db.Save(cs).Error
}

// appendStep adds a StepRecord to the in-memory list and re-serialises
// StepsReached so a subsequent db.Save persists it. Called by Advance()
// and by GetOrCreateChainState for the entry step.
func (cs *ChainState) appendStep(rec StepRecord) error {
	cs.StepsList = append(cs.StepsList, rec)
	raw, err := json.Marshal(cs.StepsList)
	if err != nil {
		return fmt.Errorf("chain_state: encode steps_reached: %w", err)
	}
	cs.StepsReached = string(raw)
	return nil
}

// Advance moves the state machine to the given step. inputs is the map
// of raw values captured at that step; the method applies the chain's
// hash_on_capture rules before persisting, so a caller can pass plaintext
// knowing it will not reach disk. The call is monotonic and idempotent:
//
//   - If stepId is unknown in the chain, returns ErrStepNotInChain.
//   - If stepId equals CurrentStep, the inputs are merged into the
//     latest StepRecord (handles re-submissions of the same step).
//   - If stepId precedes CurrentStep in the chain, returns
//     ErrRegressionBlocked. The caller should log and move on.
//   - Otherwise the step is appended and CurrentStep is updated.
//
// The chain argument is passed in rather than looked up from a registry
// so tests can supply fixtures without touching global state.
func (cs *ChainState) Advance(chain *AttackChain, stepId string, inputs map[string]string) error {
	if chain == nil {
		return errors.New("chain_state: chain is nil")
	}
	target := chain.StepById(stepId)
	if target == nil {
		return ErrStepNotInChain
	}

	hashed, err := hashInputs(target, inputs)
	if err != nil {
		return err
	}

	if stepId == cs.CurrentStep {
		// Re-submission: merge inputs into the latest record and
		// refresh UpdatedAt. No new StepRecord is appended so the
		// funnel count is unaffected.
		if len(cs.StepsList) > 0 {
			last := &cs.StepsList[len(cs.StepsList)-1]
			if last.Inputs == nil {
				last.Inputs = map[string]string{}
			}
			for k, v := range hashed {
				last.Inputs[k] = v
			}
			raw, merr := json.Marshal(cs.StepsList)
			if merr != nil {
				return fmt.Errorf("chain_state: encode merge: %w", merr)
			}
			cs.StepsReached = string(raw)
		}
		cs.UpdatedAt = time.Now().UTC()
		return db.Save(cs).Error
	}

	// Build the step-ordering map to enforce monotonic advance.
	// The chain is a DAG with a single linear path in v1, so BFS from
	// the entry gives each step a unique depth we can compare.
	order := stepDepths(chain)
	if order[stepId] < order[cs.CurrentStep] {
		return ErrRegressionBlocked
	}

	now := time.Now().UTC()
	rec := StepRecord{StepId: stepId, ReachedAt: now, Inputs: hashed}
	if err := cs.appendStep(rec); err != nil {
		return err
	}
	cs.CurrentStep = stepId
	cs.UpdatedAt = now
	return db.Save(cs).Error
}

// stepDepths returns a map of step id -> shortest-path distance from the
// entry step, used by Advance() to tell whether a target step is ahead
// of or behind CurrentStep. Steps that are not reachable from the entry
// are absent from the map; the validator already guarantees that no such
// steps exist in a well-formed chain.
//
// v2 of the DSL can branch (Step.Branches), so a step may have multiple
// successors. BFS computes the shortest-path depth from the entry so
// Advance's monotonic check still enforces forward motion even when two
// paths of unequal length share a step.
func stepDepths(chain *AttackChain) map[string]int {
	depths := map[string]int{}
	entry := chain.EntryStep()
	if entry == nil {
		return depths
	}
	queue := []string{entry.Id}
	depths[entry.Id] = 0
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		s := chain.StepById(cur)
		if s == nil {
			continue
		}
		successors := make([]string, 0, 1+len(s.Branches))
		if s.Next != "" {
			successors = append(successors, s.Next)
		}
		for _, b := range s.Branches {
			successors = append(successors, b.Next)
		}
		for _, next := range successors {
			if _, seen := depths[next]; seen {
				continue
			}
			depths[next] = depths[cur] + 1
			queue = append(queue, next)
		}
	}
	return depths
}

// hashInputs applies the chain-declared hash_on_capture rules to a map of
// raw captured values. Values for inputs marked HashOnCapture=true are
// replaced with sha256("capture:" + value) hex-encoded; other values
// pass through. Unknown input names are dropped — the chain file is the
// source of truth for what is kept.
func hashInputs(step *Step, inputs map[string]string) (map[string]string, error) {
	if len(inputs) == 0 {
		return nil, nil
	}
	known := make(map[string]Input, len(step.Inputs))
	for _, in := range step.Inputs {
		known[in.Name] = in
	}
	out := make(map[string]string, len(inputs))
	for name, raw := range inputs {
		in, ok := known[name]
		if !ok {
			continue
		}
		if in.HashOnCapture {
			out[name] = hashCapture(raw)
		} else {
			out[name] = raw
		}
	}
	return out, nil
}

// hashCapture is deliberately a one-way function with a fixed domain
// separator. The thesis analytics only ever need the hash's equality
// across submissions (to count unique victims per step); the plaintext
// is never required so we do not need HMAC or a salt.
func hashCapture(raw string) string {
	h := sha256.Sum256([]byte("gishflow:chain-capture:" + raw))
	return hex.EncodeToString(h[:])
}

// ChainStepCounts is the per-step occupancy returned by the analytics
// endpoint — how many victims stopped at each step of a chain.
// QuizStats reports attempts and correct answers per step so dashboards
// can show a learning-check completion rate alongside the funnel.
type ChainStepCounts struct {
	ChainId   string                `json:"chain_id"`
	Counts    map[string]int        `json:"counts"`
	Total     int                   `json:"total"`
	QuizStats map[string]QuizResult `json:"quiz_stats,omitempty"`
}

// QuizResult is the rolled-up quiz outcome for one step across every
// victim who saw that step's training page.
type QuizResult struct {
	Attempts int `json:"attempts"`
	Correct  int `json:"correct"`
}

// GetChainFunnel returns per-step occupancy across all ChainStates of a
// campaign. The map keys are step ids as declared in the chain; a step
// absent from the map had zero victims pass through it.
//
// A campaign that uses the legacy single-step funnel (no ChainId) has no
// ChainState rows and the returned ChainStepCounts.Total is zero. The
// handler layer treats that as "chain analytics does not apply" and
// falls back to the existing funnel endpoint.
func GetChainFunnel(campaignID int64) (ChainStepCounts, error) {
	rows := []ChainState{}
	if err := db.Where("campaign_id = ?", campaignID).Find(&rows).Error; err != nil {
		return ChainStepCounts{}, err
	}
	out := ChainStepCounts{Counts: map[string]int{}, QuizStats: map[string]QuizResult{}}
	if len(rows) == 0 {
		return out, nil
	}
	out.ChainId = rows[0].ChainId
	for i := range rows {
		r := &rows[i]
		out.Counts[r.CurrentStep]++
		out.Total++
		if err := r.LoadSteps(); err != nil {
			continue
		}
		for stepId, ans := range r.QuizAnswers {
			q := out.QuizStats[stepId]
			q.Attempts++
			if ans.Correct {
				q.Correct++
			}
			out.QuizStats[stepId] = q
		}
	}
	return out, nil
}
