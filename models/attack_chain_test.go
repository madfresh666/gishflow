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
