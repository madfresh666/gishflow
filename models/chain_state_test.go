package models

import (
	"io/ioutil"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/check.v1"
)

// ---- Pure-function tests (no DB) --------------------------------------

func TestHashCapture_isDeterministic(t *testing.T) {
	a := hashCapture("hunter2")
	b := hashCapture("hunter2")
	if a != b {
		t.Fatalf("same input must hash the same: %s vs %s", a, b)
	}
	if len(a) != 64 {
		t.Fatalf("expected 64 hex chars, got %d", len(a))
	}
	if a == "hunter2" {
		t.Fatalf("hash must not equal plaintext")
	}
}

func TestHashCapture_differentInputsHashDifferently(t *testing.T) {
	if hashCapture("a") == hashCapture("b") {
		t.Fatalf("different inputs must hash differently")
	}
}

func TestHashInputs_appliesChainDeclaredHashing(t *testing.T) {
	step := &Step{
		Id:   "login",
		Kind: StepFormSubmitted,
		Inputs: []Input{
			{Name: "email", Type: InputEmail, Required: true, HashOnCapture: false},
			{Name: "pw", Type: InputPassword, Required: true, HashOnCapture: true},
		},
	}
	out, err := hashInputs(step, map[string]string{
		"email": "user@example.com",
		"pw":    "hunter2",
		"junk":  "ignored",
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if out["email"] != "user@example.com" {
		t.Fatalf("email should pass through, got %q", out["email"])
	}
	if out["pw"] == "hunter2" {
		t.Fatalf("password must not be stored plaintext")
	}
	if _, present := out["junk"]; present {
		t.Fatalf("unknown input names must be dropped, got %q", out["junk"])
	}
}

func TestStepDepths_linearChainGivesIncreasingDepths(t *testing.T) {
	chain := &AttackChain{
		Id: "c", Version: 1, Name: "c",
		Steps: []Step{
			{Id: "a", Kind: StepEmailSent, Next: "b"},
			{Id: "b", Kind: StepEmailOpened, Next: "c"},
			{Id: "c", Kind: StepLinkClicked},
		},
	}
	d := stepDepths(chain)
	if d["a"] != 0 || d["b"] != 1 || d["c"] != 2 {
		t.Fatalf("expected 0/1/2 depths, got %v", d)
	}
}

// ---- Registry tests (filesystem, no DB) --------------------------------

func TestLoadChainsFromDir_loadsValidExampleAndRejectsBadFile(t *testing.T) {
	resetRegistryForTests()
	defer resetRegistryForTests()

	dir := t.TempDir()
	good := `{"id":"ok","version":1,"name":"ok","steps":[` +
		`{"id":"a","kind":"email_sent","next":"b"},` +
		`{"id":"b","kind":"link_clicked"}],"teaching":{"per_step":{}}}`
	bad := `{"id":"","version":1,"name":"","steps":[]}`
	must(t, writeFile(dir, "good.json", good))
	must(t, writeFile(dir, "bad.json", bad))
	// A non-json file must be ignored, not errored on.
	must(t, writeFile(dir, "notes.txt", "just a readme"))

	loaded, issues, err := LoadChainsFromDir(dir)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(loaded) != 1 || loaded[0].Id != "ok" {
		t.Fatalf("expected 1 loaded chain id=ok, got %+v", loaded)
	}
	if len(issues) != 1 {
		t.Fatalf("expected 1 issue for bad.json, got %+v", issues)
	}
	if !strings.Contains(issues[0].Message, "id is required") {
		t.Fatalf("issue message should name the id-required rule, got %q", issues[0].Message)
	}
	if GetChain("ok") == nil {
		t.Fatalf("GetChain should return the loaded chain")
	}
	if GetChain("ghost") != nil {
		t.Fatalf("GetChain should return nil for unknown id")
	}
	ids := ListChainIds()
	if len(ids) != 1 || ids[0] != "ok" {
		t.Fatalf("expected [ok], got %v", ids)
	}
}

func TestLoadChainsFromDir_detectsDuplicateIds(t *testing.T) {
	resetRegistryForTests()
	defer resetRegistryForTests()

	dir := t.TempDir()
	body := `{"id":"dup","version":1,"name":"dup","steps":[` +
		`{"id":"a","kind":"email_sent","next":"b"},` +
		`{"id":"b","kind":"link_clicked"}],"teaching":{"per_step":{}}}`
	must(t, writeFile(dir, "one.json", body))
	must(t, writeFile(dir, "two.json", body))

	loaded, issues, err := LoadChainsFromDir(dir)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("exactly one chain should win on duplicate id, got %d", len(loaded))
	}
	if len(issues) != 1 || !strings.Contains(issues[0].Message, "duplicate chain id") {
		t.Fatalf("expected duplicate-id issue, got %+v", issues)
	}
}

// ---- DB-backed tests (gocheck suite) -----------------------------------

func (s *ModelsSuite) TestChainState_createAdvanceFunnel(c *check.C) {
	// Make sure chain_states starts empty and ends empty — other tests
	// in this suite don't know about this table and TearDownTest in
	// models_test.go doesn't delete it.
	db.Delete(ChainState{})
	defer db.Delete(ChainState{})

	// Seed a campaign and one result.
	camp := s.createCampaign(c)

	result := Result{
		CampaignId:    camp.Id,
		UserId:        1,
		RId:           "rid-advance-1",
		Status:        "Scheduled",
		BaseRecipient: BaseRecipient{Email: "t@example.com", FirstName: "T", LastName: "T"},
	}
	c.Assert(db.Save(&result).Error, check.Equals, nil)

	chain := &AttackChain{
		Id: "ctest", Version: 1, Name: "ctest",
		Steps: []Step{
			{Id: "sent", Kind: StepEmailSent, Next: "clicked"},
			{Id: "clicked", Kind: StepLinkClicked, Next: "login"},
			{Id: "login", Kind: StepFormSubmitted, Inputs: []Input{
				{Name: "pw", Type: InputPassword, Required: true, HashOnCapture: true},
			}},
		},
	}
	c.Assert(chain.Validate(), check.IsNil)

	// First call creates the row at the entry step.
	cs, err := GetOrCreateChainState(camp.Id, result.Id, chain)
	c.Assert(err, check.IsNil)
	c.Assert(cs.CurrentStep, check.Equals, "sent")
	c.Assert(len(cs.StepsList), check.Equals, 1)

	// Second call is idempotent — same row, no new step record.
	cs2, err := GetOrCreateChainState(camp.Id, result.Id, chain)
	c.Assert(err, check.IsNil)
	c.Assert(cs2.Id, check.Equals, cs.Id)
	c.Assert(len(cs2.StepsList), check.Equals, 1)

	// Advance forward through the chain.
	c.Assert(cs2.Advance(chain, "clicked", nil), check.IsNil)
	c.Assert(cs2.CurrentStep, check.Equals, "clicked")

	c.Assert(cs2.Advance(chain, "login", map[string]string{"pw": "hunter2"}), check.IsNil)
	c.Assert(cs2.CurrentStep, check.Equals, "login")
	// The captured password must be hashed, never the plaintext.
	last := cs2.StepsList[len(cs2.StepsList)-1]
	c.Assert(last.Inputs["pw"] != "hunter2", check.Equals, true)
	c.Assert(len(last.Inputs["pw"]), check.Equals, 64)

	// Regression is refused.
	err = cs2.Advance(chain, "clicked", nil)
	c.Assert(err, check.Equals, ErrRegressionBlocked)
	c.Assert(cs2.CurrentStep, check.Equals, "login")

	// Unknown step is refused.
	err = cs2.Advance(chain, "ghost", nil)
	c.Assert(err, check.Equals, ErrStepNotInChain)

	// Chain funnel reports one victim at "login".
	funnel, err := GetChainFunnel(camp.Id)
	c.Assert(err, check.IsNil)
	c.Assert(funnel.Total, check.Equals, 1)
	c.Assert(funnel.Counts["login"], check.Equals, 1)
	c.Assert(funnel.ChainId, check.Equals, "ctest")
}

// TestChainState_quizAnswerRoundTrip covers the full quiz path end to
// end against a real sqlite row: record a correct answer, re-fetch the
// state, verify the roll-up in GetChainFunnel reflects it.
func (s *ModelsSuite) TestChainState_quizAnswerRoundTrip(c *check.C) {
	db.Delete(ChainState{})
	defer db.Delete(ChainState{})

	camp := s.createCampaign(c)
	result := Result{
		CampaignId:    camp.Id,
		UserId:        1,
		RId:           "rid-quiz-1",
		Status:        "Scheduled",
		BaseRecipient: BaseRecipient{Email: "q@example.com", FirstName: "Q", LastName: "Q"},
	}
	c.Assert(db.Save(&result).Error, check.IsNil)

	chain := &AttackChain{
		Id: "qtest", Version: 1, Name: "qtest",
		Steps: []Step{
			{Id: "sent", Kind: StepEmailSent, Next: "clicked"},
			{Id: "clicked", Kind: StepLinkClicked, Quiz: &Quiz{
				Question: "Where should the URL point?",
				Choices:  []string{"here", "the real domain", "it doesn't matter"},
				Correct:  1,
			}},
		},
	}
	c.Assert(chain.Validate(), check.IsNil)

	cs, err := GetOrCreateChainState(camp.Id, result.Id, chain)
	c.Assert(err, check.IsNil)
	c.Assert(cs.Advance(chain, "clicked", nil), check.IsNil)

	// Correct answer: choice == chain.Correct.
	c.Assert(cs.RecordQuizAnswer(chain, "clicked", 1), check.IsNil)
	c.Assert(cs.QuizAnswers["clicked"].Correct, check.Equals, true)
	c.Assert(cs.QuizAnswers["clicked"].Choice, check.Equals, 1)

	// Re-fetch to prove it round-trips through the DB.
	fresh := ChainState{}
	c.Assert(db.Where("result_id=?", result.Id).First(&fresh).Error, check.IsNil)
	c.Assert(fresh.LoadSteps(), check.IsNil)
	c.Assert(fresh.QuizAnswers["clicked"].Correct, check.Equals, true)

	// Out-of-range choice is refused.
	err = cs.RecordQuizAnswer(chain, "clicked", 99)
	c.Assert(err, check.NotNil)
	c.Assert(strings.Contains(err.Error(), "out of range"), check.Equals, true)

	// Step with no quiz is refused.
	err = cs.RecordQuizAnswer(chain, "sent", 0)
	c.Assert(err, check.NotNil)
	c.Assert(strings.Contains(err.Error(), "no quiz"), check.Equals, true)

	funnel, err := GetChainFunnel(camp.Id)
	c.Assert(err, check.IsNil)
	c.Assert(funnel.QuizStats["clicked"].Attempts, check.Equals, 1)
	c.Assert(funnel.QuizStats["clicked"].Correct, check.Equals, 1)
}

// ---- helpers ------------------------------------------------------------

func writeFile(dir, name, body string) error {
	return ioutil.WriteFile(filepath.Join(dir, name), []byte(body), 0o600)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
}
