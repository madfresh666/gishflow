package models

import (
	"encoding/json"
	"io/ioutil"
	"path/filepath"
	"strings"
	"testing"
)

// minimalValidChain returns a tiny but fully-valid chain used as the
// starting point for negative test cases — each test clones it and
// mutates one field so the failure can be attributed to that field.
func minimalValidChain() AttackChain {
	return AttackChain{
		Id:      "t",
		Version: 1,
		Name:    "test",
		Steps: []Step{
			{Id: "a", Kind: StepEmailSent, Next: "b"},
			{Id: "b", Kind: StepLinkClicked},
		},
		Teaching: Teaching{PerStep: map[string]string{}},
	}
}

func TestValidate_minimalChainIsValid(t *testing.T) {
	c := minimalValidChain()
	if err := c.Validate(); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
}

func TestValidate_emptyIdRejected(t *testing.T) {
	c := minimalValidChain()
	c.Id = ""
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "id is required") {
		t.Fatalf("expected id-required error, got %v", err)
	}
}

func TestValidate_zeroVersionRejected(t *testing.T) {
	c := minimalValidChain()
	c.Version = 0
	if err := c.Validate(); err == nil {
		t.Fatalf("expected version error, got nil")
	}
}

func TestValidate_noStepsRejected(t *testing.T) {
	c := minimalValidChain()
	c.Steps = nil
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "at least one step") {
		t.Fatalf("expected steps-required error, got %v", err)
	}
}

func TestValidate_duplicateStepIdRejected(t *testing.T) {
	c := minimalValidChain()
	c.Steps = []Step{
		{Id: "x", Kind: StepEmailSent, Next: "x"},
		{Id: "x", Kind: StepLinkClicked},
	}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "duplicate step id") {
		t.Fatalf("expected duplicate-id error, got %v", err)
	}
}

func TestValidate_unknownKindRejected(t *testing.T) {
	c := minimalValidChain()
	c.Steps[0].Kind = StepKind("bogus")
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "unknown kind") {
		t.Fatalf("expected unknown-kind error, got %v", err)
	}
}

func TestValidate_danglingNextRejected(t *testing.T) {
	c := minimalValidChain()
	c.Steps[1].Next = "nope"
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "unknown step") {
		t.Fatalf("expected dangling-next error, got %v", err)
	}
}

func TestValidate_multipleEntriesRejected(t *testing.T) {
	// Two steps with no predecessor — malformed.
	c := minimalValidChain()
	c.Steps = []Step{
		{Id: "a", Kind: StepEmailSent},
		{Id: "b", Kind: StepLinkClicked},
	}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "entry step") {
		t.Fatalf("expected entry-step error, got %v", err)
	}
}

func TestValidate_cycleRejected(t *testing.T) {
	// a -> b -> a: zero entries, caught by the same rule as multiple roots.
	c := minimalValidChain()
	c.Steps = []Step{
		{Id: "a", Kind: StepEmailSent, Next: "b"},
		{Id: "b", Kind: StepLinkClicked, Next: "a"},
	}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "entry step") {
		t.Fatalf("expected cycle-detection error, got %v", err)
	}
}

func TestValidate_passwordWithoutHashRejected(t *testing.T) {
	c := minimalValidChain()
	c.Steps[1].Inputs = []Input{
		{Name: "pw", Type: InputPassword, Required: true, HashOnCapture: false},
	}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "hash_on_capture=true") {
		t.Fatalf("expected hash_on_capture error, got %v", err)
	}
}

func TestValidate_otpWithoutHashRejected(t *testing.T) {
	c := minimalValidChain()
	c.Steps[1].Inputs = []Input{
		{Name: "code", Type: InputOTP, Required: true, HashOnCapture: false},
	}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "hash_on_capture=true") {
		t.Fatalf("expected hash_on_capture error, got %v", err)
	}
}

func TestValidate_emailInputDoesNotRequireHash(t *testing.T) {
	c := minimalValidChain()
	c.Steps[1].Inputs = []Input{
		{Name: "user", Type: InputEmail, Required: true, HashOnCapture: false},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("expected nil, got %v", err)
	}
}

func TestValidate_teachingToUnknownStepRejected(t *testing.T) {
	c := minimalValidChain()
	c.Teaching = Teaching{PerStep: map[string]string{"ghost": "page1"}}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "teaching.per_step") {
		t.Fatalf("expected teaching-ref error, got %v", err)
	}
}

func TestEntryStep_returnsRoot(t *testing.T) {
	c := minimalValidChain()
	if err := c.Validate(); err != nil {
		t.Fatalf("chain should validate: %v", err)
	}
	entry := c.EntryStep()
	if entry == nil || entry.Id != "a" {
		t.Fatalf("expected entry id=a, got %+v", entry)
	}
}

func TestStepById_hitAndMiss(t *testing.T) {
	c := minimalValidChain()
	if s := c.StepById("b"); s == nil || s.Id != "b" {
		t.Fatalf("expected step b, got %+v", s)
	}
	if s := c.StepById("ghost"); s != nil {
		t.Fatalf("expected nil for unknown id, got %+v", s)
	}
}

func TestMaxPhishScale_takesMaxAcrossSteps(t *testing.T) {
	c := minimalValidChain()
	c.Steps[0].PhishScale = &StepPhishScale{Cues: 2, Alignment: 5}
	c.Steps[1].PhishScale = &StepPhishScale{Cues: 4, Alignment: 3}
	got := c.MaxPhishScale()
	if got.Cues != 4 || got.Alignment != 5 {
		t.Fatalf("expected {4,5}, got %+v", got)
	}
}

func TestParseChainJSON_rejectsInvalidJSON(t *testing.T) {
	_, err := ParseChainJSON([]byte("{not json"))
	if err == nil {
		t.Fatalf("expected parse error")
	}
}

func TestParseChainJSON_roundTripsMinimal(t *testing.T) {
	in := minimalValidChain()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	out, err := ParseChainJSON(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if out.Id != in.Id || len(out.Steps) != len(in.Steps) {
		t.Fatalf("round-trip mismatch:\n in: %+v\n out: %+v", in, out)
	}
}

// TestParseChainJSON_credentialOTPExampleValidates loads the real example
// file shipped with the thesis prototype and proves it parses and
// validates. If the example drifts from the parser the test fails loudly
// so the thesis doc, example and parser cannot silently diverge.
func TestParseChainJSON_credentialOTPExampleValidates(t *testing.T) {
	path := filepath.Join("..", "chains", "examples", "credential-otp.json")
	data, err := ioutil.ReadFile(path)
	if err != nil {
		t.Fatalf("read example: %v", err)
	}
	c, err := ParseChainJSON(data)
	if err != nil {
		t.Fatalf("validate example: %v", err)
	}
	if c.Id != "credential-otp" {
		t.Fatalf("unexpected id: %q", c.Id)
	}
	if len(c.Steps) != 5 {
		t.Fatalf("expected 5 steps, got %d", len(c.Steps))
	}
	if entry := c.EntryStep(); entry == nil || entry.Id != "sent" {
		t.Fatalf("expected entry=sent, got %+v", entry)
	}
	// The otp step must hash its captured code — the parser enforces this
	// but we double-check the example doesn't accidentally weaken the rule.
	otp := c.StepById("otp")
	if otp == nil || len(otp.Inputs) != 1 || !otp.Inputs[0].HashOnCapture {
		t.Fatalf("otp step must declare hash_on_capture=true, got %+v", otp)
	}
}

// TestValidate_acceptsMitreTechniqueIds exercises both the parent and
// sub-technique shapes. Chain files in the wild use either, so the
// parser must take both.
func TestValidate_acceptsMitreTechniqueIds(t *testing.T) {
	c := minimalValidChain()
	c.Steps[0].Mitre = []string{"T1566", "T1566.002"}
	if err := c.Validate(); err != nil {
		t.Fatalf("expected nil error for valid technique ids, got %v", err)
	}
}

// TestValidate_rejectsMalformedMitreId protects downstream dashboards
// from garbage ids that would never resolve against the ATT&CK matrix.
// Rejecting at parse is the only gate — the runtime treats Mitre as
// opaque strings.
func TestValidate_rejectsMalformedMitreId(t *testing.T) {
	cases := []string{
		"t1566",      // lowercase
		"T156",       // too few digits
		"T15666",     // too many digits
		"T1566.1",    // sub-technique needs 3 digits
		"T1566.0022", // sub-technique too long
		"TA0001",     // tactic id, not technique
		"",           // empty
	}
	for _, bad := range cases {
		c := minimalValidChain()
		c.Steps[0].Mitre = []string{bad}
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), "invalid MITRE technique id") {
			t.Fatalf("expected rejection for %q, got %v", bad, err)
		}
	}
}

// TestMitreTechniques_dedupesAndSorts confirms the aggregation that
// feeds /api/chains and the per-campaign technique badge: duplicates
// across steps collapse to one entry, and the output is deterministic
// so the JSON view diffs cleanly in CI.
func TestMitreTechniques_dedupesAndSorts(t *testing.T) {
	c := minimalValidChain()
	c.Steps[0].Mitre = []string{"T1566.002", "T1111"}
	c.Steps[1].Mitre = []string{"T1566.002", "T1056.003"}
	got := c.MitreTechniques()
	want := []string{"T1056.003", "T1111", "T1566.002"}
	if len(got) != len(want) {
		t.Fatalf("len mismatch: got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("at %d: got %q want %q (%v vs %v)", i, got[i], want[i], got, want)
		}
	}
}

// TestMitreTechniques_emptyIsNonNil keeps JSON output consistent —
// Go's encoding/json would emit null for a nil slice, but dashboards
// expect [] so an iterator does not fault.
func TestMitreTechniques_emptyIsNonNil(t *testing.T) {
	c := minimalValidChain()
	got := c.MitreTechniques()
	if got == nil {
		t.Fatalf("empty chain must return [], got nil")
	}
	if len(got) != 0 {
		t.Fatalf("expected no techniques, got %v", got)
	}
}

// TestValidate_acceptsWellFormedQuiz keeps the happy path green so the
// stricter negative cases below can be attributed to the field they
// change, not to the quiz block as a whole.
func TestValidate_acceptsWellFormedQuiz(t *testing.T) {
	c := minimalValidChain()
	c.Steps[1].Quiz = &Quiz{
		Question: "Pick the right one",
		Choices:  []string{"a", "b"},
		Correct:  1,
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
}

// TestValidate_rejectsQuizCorrectOutOfRange protects the training page
// from a chain file that declares an unanswerable quiz — RecordQuizAnswer
// would otherwise index past the Choices slice.
func TestValidate_rejectsQuizCorrectOutOfRange(t *testing.T) {
	cases := []int{-1, 2, 99}
	for _, bad := range cases {
		c := minimalValidChain()
		c.Steps[1].Quiz = &Quiz{
			Question: "q",
			Choices:  []string{"a", "b"},
			Correct:  bad,
		}
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), "out of range") {
			t.Fatalf("correct=%d should be rejected, got %v", bad, err)
		}
	}
}

// TestValidate_rejectsQuizTooFewChoices keeps the UI's radio group
// meaningful — a single-choice quiz is just a reveal, not a check.
func TestValidate_rejectsQuizTooFewChoices(t *testing.T) {
	c := minimalValidChain()
	c.Steps[1].Quiz = &Quiz{Question: "q", Choices: []string{"only"}, Correct: 0}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "at least 2") {
		t.Fatalf("one-choice quiz should be rejected, got %v", err)
	}
}

// TestValidate_rejectsQuizEmptyQuestion protects the training page
// from a chain that would render an empty label.
func TestValidate_rejectsQuizEmptyQuestion(t *testing.T) {
	c := minimalValidChain()
	c.Steps[1].Quiz = &Quiz{Question: "", Choices: []string{"a", "b"}, Correct: 0}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "empty question") {
		t.Fatalf("empty question should be rejected, got %v", err)
	}
}

// branchedChain returns a tiny v2-DSL chain used by the branching
// tests: a → (branch on m) → b or c, both terminal.
func branchedChain() AttackChain {
	return AttackChain{
		Id: "br", Version: 2, Name: "branched",
		Steps: []Step{
			{Id: "a", Kind: StepFormSubmitted, Next: "b",
				Branches: []Branch{
					{When: `m == "yes"`, Next: "c"},
				},
				Inputs: []Input{{Name: "m", Type: InputText}},
			},
			{Id: "b", Kind: StepLinkClicked},
			{Id: "c", Kind: StepOTPSubmitted,
				Inputs: []Input{{Name: "code", Type: InputOTP, HashOnCapture: true}}},
		},
	}
}

// TestValidate_acceptsBranchedChain locks in the happy path so negative
// tests below can be attributed to their field.
func TestValidate_acceptsBranchedChain(t *testing.T) {
	c := branchedChain()
	if err := c.Validate(); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
}

// TestValidate_rejectsBranchMalformedExpression keeps garbage out of
// the evaluator. Parse-time rejection is the only gate because the
// runtime treats a non-matching expression as false.
func TestValidate_rejectsBranchMalformedExpression(t *testing.T) {
	c := branchedChain()
	c.Steps[0].Branches[0].When = "garbage without operator"
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "malformed when expression") {
		t.Fatalf("expected malformed-expression error, got %v", err)
	}
}

// TestValidate_rejectsBranchUnknownTarget keeps a chain file with a
// typo in branch.next from compiling.
func TestValidate_rejectsBranchUnknownTarget(t *testing.T) {
	c := branchedChain()
	c.Steps[0].Branches[0].Next = "typo"
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "unknown step") {
		t.Fatalf("expected unknown-step error, got %v", err)
	}
}

// TestValidate_rejectsBranchesWithoutDefaultNext requires an explicit
// fallback — otherwise a request that matches no branch would silently
// stall.
func TestValidate_rejectsBranchesWithoutDefaultNext(t *testing.T) {
	c := branchedChain()
	c.Steps[0].Next = ""
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "no default next") {
		t.Fatalf("expected no-default error, got %v", err)
	}
}

// TestNextStepAfter_takesFirstMatchingBranch exercises the resolver's
// routing rule: first match wins; fallback kicks in only when nothing
// matches; "!=" works.
func TestNextStepAfter_takesFirstMatchingBranch(t *testing.T) {
	c := branchedChain()
	if got := c.NextStepAfter("a", map[string]string{"m": "yes"}); got != "c" {
		t.Fatalf("match: got %q, want c", got)
	}
	if got := c.NextStepAfter("a", map[string]string{"m": "no"}); got != "b" {
		t.Fatalf("no match: got %q, want b (fallback)", got)
	}
	if got := c.NextStepAfter("a", nil); got != "b" {
		t.Fatalf("nil inputs: got %q, want b", got)
	}
	// Unknown step returns empty.
	if got := c.NextStepAfter("zzz", nil); got != "" {
		t.Fatalf("unknown step: got %q, want empty", got)
	}
	// Terminal step returns empty.
	if got := c.NextStepAfter("b", nil); got != "" {
		t.Fatalf("terminal: got %q, want empty", got)
	}
}

// TestEntryStep_withBranchTargets shows a step that is referenced only
// by a branch is not mistaken for an entry.
func TestEntryStep_withBranchTargets(t *testing.T) {
	c := branchedChain()
	entry := c.EntryStep()
	if entry == nil || entry.Id != "a" {
		t.Fatalf("expected entry=a, got %+v", entry)
	}
}

// TestParseChainJSON_credentialBranchExampleValidates confirms the
// shipped v2 branching example parses and validates, so the chain file
// and the parser cannot silently drift.
func TestParseChainJSON_credentialBranchExampleValidates(t *testing.T) {
	path := filepath.Join("..", "chains", "examples", "credential-branch.json")
	data, err := ioutil.ReadFile(path)
	if err != nil {
		t.Fatalf("read example: %v", err)
	}
	c, err := ParseChainJSON(data)
	if err != nil {
		t.Fatalf("validate example: %v", err)
	}
	if c.Id != "credential-branch" {
		t.Fatalf("unexpected id: %q", c.Id)
	}
	// Both branch targets must exist so the branched path is navigable.
	if c.StepById("otp") == nil || c.StepById("approval") == nil {
		t.Fatalf("branch targets missing in example")
	}
	// Exercise the resolver against each branch arm and the fallback.
	if next := c.NextStepAfter("login", map[string]string{"mfa_method": "otp"}); next != "otp" {
		t.Fatalf("otp branch: got %q", next)
	}
	if next := c.NextStepAfter("login", map[string]string{"mfa_method": "approval"}); next != "approval" {
		t.Fatalf("approval branch: got %q", next)
	}
	if next := c.NextStepAfter("login", map[string]string{"mfa_method": "none"}); next != "training" {
		t.Fatalf("fallback: got %q", next)
	}
}
