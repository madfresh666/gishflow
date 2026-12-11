package controllers

import (
	"bytes"
	"html/template"
	"path/filepath"
	"testing"

	"github.com/gophish/gophish/models"
)

// chainFixture builds a small AttackChain for handler-helper tests. It
// is kept here rather than in a shared helper so the controllers package
// does not reach into model internals outside what the handler needs.
func chainFixture() *models.AttackChain {
	return &models.AttackChain{
		Id: "t", Version: 1, Name: "t",
		Steps: []models.Step{
			{Id: "sent", Kind: models.StepEmailSent, Next: "clicked"},
			{Id: "clicked", Kind: models.StepLinkClicked, Next: "login"},
			{Id: "login", Kind: models.StepFormSubmitted, Next: "otp", Inputs: []models.Input{
				{Name: "password", Type: models.InputPassword, Required: true, HashOnCapture: true},
			}},
			{Id: "otp", Kind: models.StepOTPSubmitted, Inputs: []models.Input{
				{Name: "code", Type: models.InputOTP, Required: true, HashOnCapture: true},
			}},
		},
		Teaching: models.Teaching{PerStep: map[string]string{
			"clicked": "train_clicked_only",
			"login":   "train_gave_password",
			"otp":     "train_gave_otp",
		}},
	}
}

func TestChainHasStep(t *testing.T) {
	c := chainFixture()
	if !chainHasStep(c, chainStepOTPSubmitted) {
		t.Fatalf("expected chain to have otp step")
	}
	if chainHasStep(c, "no_such_kind") {
		t.Fatalf("unknown kind must not report present")
	}
}

func TestPickTrainingTemplate_usesChainMapping(t *testing.T) {
	c := chainFixture()
	cases := []struct {
		terminal string
		want     string
	}{
		{"clicked", "train_clicked_only.html"},
		{"login", "train_gave_password.html"},
		{"otp", "train_gave_otp.html"},
	}
	for _, tc := range cases {
		got := pickTrainingTemplate(c, tc.terminal)
		if got != tc.want {
			t.Fatalf("terminal=%s: want %q, got %q", tc.terminal, tc.want, got)
		}
	}
}

func TestPickTrainingTemplate_fallsBackByKindWhenMappingMissing(t *testing.T) {
	c := chainFixture()
	c.Teaching = models.Teaching{PerStep: map[string]string{}}
	if got := pickTrainingTemplate(c, chainStepOTPSubmitted); got != "train_gave_otp.html" {
		t.Fatalf("otp fallback: got %q", got)
	}
	if got := pickTrainingTemplate(c, chainStepFormSubmitted); got != "train_gave_password.html" {
		t.Fatalf("form fallback: got %q", got)
	}
	if got := pickTrainingTemplate(c, chainStepLinkClicked); got != "train_clicked_only.html" {
		t.Fatalf("click fallback: got %q", got)
	}
	if got := pickTrainingTemplate(c, "unknown"); got != "train_generic.html" {
		t.Fatalf("generic fallback: got %q", got)
	}
}

func TestLoadChainTemplate_rejectsPathEscape(t *testing.T) {
	for _, bad := range []string{"../etc/passwd", "a/b.html", "..\\x", "sub/sub/x.html"} {
		if _, err := loadChainTemplate(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

// TestChainTemplatesAllParseAndRender walks the shipped chain templates
// and confirms each (a) parses as an html/template and (b) renders
// against the same view-model production uses. This catches template-
// syntax regressions and field-name drift that `go build` cannot see.
func TestChainTemplatesAllParseAndRender(t *testing.T) {
	names := []string{
		"login.html",
		"otp.html",
		"train_clicked_only.html",
		"train_gave_password.html",
		"train_gave_otp.html",
		"train_generic.html",
	}
	ctx := chainRenderContext{
		RId:        "rid-test",
		Email:      "u@example.com",
		FirstName:  "U",
		LastName:   "Example",
		ChainId:    "t",
		TerminalId: "login",
	}
	for _, n := range names {
		p := filepath.Join("..", chainTemplatesDir, n)
		tmpl, err := template.ParseFiles(p)
		if err != nil {
			t.Fatalf("parse %s: %v", n, err)
		}
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, ctx); err != nil {
			t.Fatalf("render %s: %v", n, err)
		}
		if buf.Len() == 0 {
			t.Fatalf("render %s produced no output", n)
		}
	}
}
