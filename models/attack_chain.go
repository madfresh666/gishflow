// Package models — attack_chain.go defines the thesis contribution: a
// declarative, step-based model of a victim's journey through a simulated
// phishing attack. The data types live here; the runtime that advances
// chain state in response to HTTP events lives in controllers/chain.go
// (Week 2 of the implementation plan — see doc/thesis/multistep-chain-design.md).
//
// v1 of the DSL is loaded from JSON. The thesis design document uses YAML
// syntax for readability; the schema is identical and a YAML loader is
// planned for Week 2 of the implementation plan. The semantic validators
// in this file are independent of the surface encoding.
package models

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
)

// mitreTechniquePattern matches a MITRE ATT&CK Enterprise technique id in
// its public form — e.g. "T1566" for the parent "Phishing" technique or
// "T1566.001" for the "Spearphishing Attachment" sub-technique. We take
// the public id as the source of truth rather than framework-internal
// numeric ids so chain files stay readable and stable across ATT&CK
// releases. Matrix prefixes (ICS, Mobile) are not supported in v1.
var mitreTechniquePattern = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

// branchExprPattern matches the v2-DSL conditional expression used by
// Step.Branches. Grammar: <input_name> ("=="|"!=") <value>. The value
// can be quoted or bare; whitespace around the operator is optional.
// The input name must be an identifier so the parser can reject typos
// loudly. See doc/thesis/multistep-chain-design.md §5.4.
var branchExprPattern = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(==|!=)\s*"?([^"]*)"?\s*$`)

// StepKind is the closed vocabulary of events a chain step can represent.
// Keeping the set closed lets the validator enforce invariants per kind
// (for example, an otp_submitted step must declare an input of type otp).
type StepKind string

const (
	StepEmailSent       StepKind = "email_sent"
	StepEmailOpened     StepKind = "email_opened"
	StepLinkClicked     StepKind = "link_clicked"
	StepFormShown       StepKind = "form_shown"
	StepFormSubmitted   StepKind = "form_submitted"
	StepOTPShown        StepKind = "otp_shown"
	StepOTPSubmitted    StepKind = "otp_submitted"
	StepApprovalShown   StepKind = "approval_shown"
	StepApprovalClicked StepKind = "approval_clicked"
	StepReportReceived  StepKind = "report_received"
)

// validStepKinds lists every StepKind the parser will accept. Update this
// when extending the vocabulary — the validator uses it for membership
// tests so that a typo in a chain file fails loudly.
var validStepKinds = map[StepKind]bool{
	StepEmailSent:       true,
	StepEmailOpened:     true,
	StepLinkClicked:     true,
	StepFormShown:       true,
	StepFormSubmitted:   true,
	StepOTPShown:        true,
	StepOTPSubmitted:    true,
	StepApprovalShown:   true,
	StepApprovalClicked: true,
	StepReportReceived:  true,
}

// InputType is the kind of value captured at a step. The parser enforces
// hash_on_capture == true whenever an input of type otp or password is
// declared — a chain that would store either in plaintext fails validation
// and will not run (see doc/thesis/multistep-chain-design.md §9).
type InputType string

const (
	InputEmail    InputType = "email"
	InputPassword InputType = "password"
	InputOTP      InputType = "otp"
	InputText     InputType = "text"
)

// Input declares a value captured at a step. HashOnCapture is enforced
// true by the validator for sensitive InputTypes.
type Input struct {
	Name          string    `json:"name"`
	Type          InputType `json:"type"`
	Required      bool      `json:"required"`
	HashOnCapture bool      `json:"hash_on_capture"`
}

// StepPhishScale is an optional per-step rating in the NIST Phish Scale
// style (Steves, Greene & Theofanos, 2020). The chain's overall difficulty
// is the maximum across steps.
type StepPhishScale struct {
	Cues      int `json:"cues"`      // observable phishing cues (0-5, fewer is harder)
	Alignment int `json:"alignment"` // premise alignment with the recipient's role (0-5)
}

// Quiz is an optional per-step multiple-choice quiz rendered on the
// training page shown to victims who stopped at that step. Correct is
// the 0-indexed position in Choices of the right answer; the validator
// enforces it is in range so a chain cannot ship with an unanswerable
// quiz. All text is treated as untrusted by the template engine
// (auto-escaped) so the author of a chain file cannot smuggle markup
// into the training page.
type Quiz struct {
	Question string   `json:"question"`
	Choices  []string `json:"choices"`
	Correct  int      `json:"correct"`
}

// Step is one node in the chain graph. Next names the successor step id,
// or is empty if the step is terminal. Mitre lists optional ATT&CK
// Enterprise technique ids that the step models; the validator checks
// each entry matches `T\d{4}(\.\d{3})?` so typos fail loudly before a
// dashboard sees them.
type Step struct {
	Id         string          `json:"id"`
	Kind       StepKind        `json:"kind"`
	Next       string          `json:"next,omitempty"`
	Branches   []Branch        `json:"branches,omitempty"`
	Inputs     []Input         `json:"inputs,omitempty"`
	PhishScale *StepPhishScale `json:"phishscale,omitempty"`
	Mitre      []string        `json:"mitre,omitempty"`
	Quiz       *Quiz           `json:"quiz,omitempty"`
}

// Branch is one guarded edge of a v2-DSL step. When any branch's When
// expression evaluates true against the captured inputs, its Next is
// taken; otherwise the step falls back to the plain Next field. First
// match wins so chain authors can order from specific to general.
type Branch struct {
	When string `json:"when"` // e.g., `mfa_method == "approval"`
	Next string `json:"next"` // target step id
}

// Teaching maps a step id to the id of the teachable-moment training page
// shown when a victim stops at that step. PerStep is intentionally sparse:
// step ids not present inherit the chain's default page (handled at render
// time, outside this parser).
type Teaching struct {
	PerStep map[string]string `json:"per_step"`
}

// AttackChain is the top-level DSL object.
type AttackChain struct {
	Id          string   `json:"id"`
	Version     int      `json:"version"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Steps       []Step   `json:"steps"`
	Teaching    Teaching `json:"teaching"`
}

// ParseChainJSON decodes a chain from JSON bytes and runs the semantic
// validator. A chain that fails validation is returned together with the
// first validation error so callers can show it in the admin UI.
func ParseChainJSON(data []byte) (*AttackChain, error) {
	var c AttackChain
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("attack_chain: json decode: %w", err)
	}
	if err := c.Validate(); err != nil {
		return &c, err
	}
	return &c, nil
}

// Validate enforces the well-formedness rules from the design document
// (§5.2). It returns the first violation it finds rather than a list;
// callers that want the list can fix one at a time and re-run.
func (c *AttackChain) Validate() error {
	if c.Id == "" {
		return errors.New("attack_chain: id is required")
	}
	if c.Version < 1 {
		return errors.New("attack_chain: version must be >= 1")
	}
	if c.Name == "" {
		return errors.New("attack_chain: name is required")
	}
	if len(c.Steps) == 0 {
		return errors.New("attack_chain: at least one step is required")
	}

	ids := make(map[string]int, len(c.Steps))
	for i, s := range c.Steps {
		if s.Id == "" {
			return fmt.Errorf("attack_chain: step[%d] has empty id", i)
		}
		if _, dup := ids[s.Id]; dup {
			return fmt.Errorf("attack_chain: duplicate step id %q", s.Id)
		}
		ids[s.Id] = i
		if !validStepKinds[s.Kind] {
			return fmt.Errorf("attack_chain: step %q has unknown kind %q", s.Id, s.Kind)
		}
		for _, in := range s.Inputs {
			if in.Name == "" {
				return fmt.Errorf("attack_chain: step %q has input with empty name", s.Id)
			}
			if (in.Type == InputPassword || in.Type == InputOTP) && !in.HashOnCapture {
				return fmt.Errorf("attack_chain: step %q input %q (type %s) must set hash_on_capture=true",
					s.Id, in.Name, in.Type)
			}
		}
		for _, tech := range s.Mitre {
			if !mitreTechniquePattern.MatchString(tech) {
				return fmt.Errorf("attack_chain: step %q has invalid MITRE technique id %q (want Tnnnn or Tnnnn.nnn)",
					s.Id, tech)
			}
		}
		if s.Quiz != nil {
			if s.Quiz.Question == "" {
				return fmt.Errorf("attack_chain: step %q quiz has empty question", s.Id)
			}
			if len(s.Quiz.Choices) < 2 {
				return fmt.Errorf("attack_chain: step %q quiz needs at least 2 choices", s.Id)
			}
			if s.Quiz.Correct < 0 || s.Quiz.Correct >= len(s.Quiz.Choices) {
				return fmt.Errorf("attack_chain: step %q quiz correct index %d out of range (0..%d)",
					s.Id, s.Quiz.Correct, len(s.Quiz.Choices)-1)
			}
		}
	}

	// Every `next` and branch target must point at a known step id. An
	// empty `next` with no branches means the step is terminal; that is
	// allowed. Each branch's When expression is parsed here so a typo
	// fails at load time rather than when the first victim hits it.
	for _, s := range c.Steps {
		if s.Next != "" {
			if _, ok := ids[s.Next]; !ok {
				return fmt.Errorf("attack_chain: step %q points next to unknown step %q", s.Id, s.Next)
			}
		}
		for i, b := range s.Branches {
			if b.Next == "" {
				return fmt.Errorf("attack_chain: step %q branch[%d] has empty next", s.Id, i)
			}
			if _, ok := ids[b.Next]; !ok {
				return fmt.Errorf("attack_chain: step %q branch[%d] points next to unknown step %q",
					s.Id, i, b.Next)
			}
			if !branchExprPattern.MatchString(b.When) {
				return fmt.Errorf("attack_chain: step %q branch[%d] has malformed when expression %q",
					s.Id, i, b.When)
			}
		}
		if len(s.Branches) > 0 && s.Next == "" {
			return fmt.Errorf("attack_chain: step %q uses branches but has no default next (needed when no branch matches)",
				s.Id)
		}
	}

	// There must be exactly one entry step — a step that is not referenced
	// as the `next` of any other step, or as a branch target. This also
	// detects cycles because a cycle leaves zero entries.
	referenced := make(map[string]bool, len(c.Steps))
	for _, s := range c.Steps {
		if s.Next != "" {
			referenced[s.Next] = true
		}
		for _, b := range s.Branches {
			referenced[b.Next] = true
		}
	}
	entries := 0
	for _, s := range c.Steps {
		if !referenced[s.Id] {
			entries++
		}
	}
	if entries != 1 {
		return fmt.Errorf("attack_chain: expected exactly one entry step, found %d (check for cycles or multiple roots)",
			entries)
	}

	// Teaching ids must reference known steps.
	for stepId := range c.Teaching.PerStep {
		if _, ok := ids[stepId]; !ok {
			return fmt.Errorf("attack_chain: teaching.per_step references unknown step %q", stepId)
		}
	}

	return nil
}

// MaxPhishScale returns the chain-wide Phish Scale as the max of each
// dimension across its steps. Steps without a scale contribute zero.
// Used by the analytics layer to label a campaign's overall difficulty.
func (c *AttackChain) MaxPhishScale() StepPhishScale {
	var out StepPhishScale
	for _, s := range c.Steps {
		if s.PhishScale == nil {
			continue
		}
		if s.PhishScale.Cues > out.Cues {
			out.Cues = s.PhishScale.Cues
		}
		if s.PhishScale.Alignment > out.Alignment {
			out.Alignment = s.PhishScale.Alignment
		}
	}
	return out
}

// EntryStep returns the single step with no predecessor. Validate() has
// already proven exactly one exists before this is called. Branch
// targets are counted as references so a step that is only ever
// reached via a branch is not misidentified as an entry.
func (c *AttackChain) EntryStep() *Step {
	referenced := make(map[string]bool, len(c.Steps))
	for _, s := range c.Steps {
		if s.Next != "" {
			referenced[s.Next] = true
		}
		for _, b := range s.Branches {
			referenced[b.Next] = true
		}
	}
	for i := range c.Steps {
		if !referenced[c.Steps[i].Id] {
			return &c.Steps[i]
		}
	}
	return nil
}

// StepById returns the step with the given id, or nil if absent.
func (c *AttackChain) StepById(id string) *Step {
	for i := range c.Steps {
		if c.Steps[i].Id == id {
			return &c.Steps[i]
		}
	}
	return nil
}

// NextStepAfter resolves the next step id after `fromStepId` in the
// context of the captured `inputs`. Branches are evaluated in declared
// order (first match wins); the plain Next field is the fallback.
// Returns "" when the step is terminal or when `fromStepId` is unknown.
func (c *AttackChain) NextStepAfter(fromStepId string, inputs map[string]string) string {
	s := c.StepById(fromStepId)
	if s == nil {
		return ""
	}
	for _, b := range s.Branches {
		if evaluateBranch(b.When, inputs) {
			return b.Next
		}
	}
	return s.Next
}

// evaluateBranch parses a `<name> <op> <value>` expression against the
// captured inputs. Missing input values are treated as "" so a chain
// author can write `mfa_method == ""` to match unset fields. Any
// expression that does not match branchExprPattern is treated as false
// — Validate() rejects malformed expressions, so this is defensive.
func evaluateBranch(expr string, inputs map[string]string) bool {
	m := branchExprPattern.FindStringSubmatch(expr)
	if len(m) != 4 {
		return false
	}
	name, op, val := m[1], m[2], m[3]
	got := inputs[name]
	switch op {
	case "==":
		return got == val
	case "!=":
		return got != val
	}
	return false
}

// MitreTechniques returns the de-duplicated, sorted set of ATT&CK
// technique ids declared anywhere in the chain. Dashboards group
// campaigns by technique so a chain file that forgets a tag disappears
// from those views — the empty slice is returned, never nil, so
// json.Marshal emits `[]` rather than `null`.
func (c *AttackChain) MitreTechniques() []string {
	seen := map[string]struct{}{}
	for _, s := range c.Steps {
		for _, t := range s.Mitre {
			seen[t] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for t := range seen {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}
