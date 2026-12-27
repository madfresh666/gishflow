package models

import (
	"encoding/json"
	"testing"
)

// chain_bundle_test.go — pure-logic tests for the bundle export /
// import format. The registry-mutating path (ApplyChainBundle)
// is covered in-situ because resetRegistryForTests is already a
// test helper.

func TestParseChainBundle_rejectsMalformed(t *testing.T) {
	cases := map[string][]byte{
		"bad json":  []byte(`{not json`),
		"wrong ver": []byte(`{"version":42,"chains":[]}`),
		"empty":     []byte(`{"version":1}`),
		"bad chain": []byte(`{"version":1,"chains":[{"id":"x","version":1,"name":"x","steps":[{"id":"a","kind":"invalid"}]}]}`),
	}
	for name, raw := range cases {
		if _, err := ParseChainBundle(raw); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestBuildAndParseChainBundle_roundtrip(t *testing.T) {
	resetRegistryForTests()
	defer resetRegistryForTests()

	chain := &AttackChain{
		Id: "roundtrip", Version: 1, Name: "roundtrip",
		Steps: []Step{
			{Id: "a", Kind: StepEmailSent, Next: "b"},
			{Id: "b", Kind: StepLinkClicked},
		},
		Teaching: Teaching{PerStep: map[string]string{}},
	}
	if err := chain.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	// Direct insert into the registry so BuildChainBundle sees it.
	defaultChainRegistry.mu.Lock()
	defaultChainRegistry.chains["roundtrip"] = chain
	defaultChainRegistry.mu.Unlock()

	bundle, err := BuildChainBundle("")
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(bundle.Chains) != 1 || bundle.Chains[0].Id != "roundtrip" {
		t.Fatalf("expected one chain roundtrip, got %+v", bundle.Chains)
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	parsed, err := ParseChainBundle(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(parsed.Chains) != 1 || parsed.Chains[0].Id != "roundtrip" {
		t.Fatalf("after parse: %+v", parsed.Chains)
	}
}

func TestApplyChainBundle_mergesIntoRegistry(t *testing.T) {
	resetRegistryForTests()
	defer resetRegistryForTests()

	// Existing chain the apply step must NOT erase.
	old := &AttackChain{
		Id: "existing", Version: 1, Name: "existing",
		Steps:    []Step{{Id: "x", Kind: StepEmailSent}},
		Teaching: Teaching{PerStep: map[string]string{}},
	}
	if err := old.Validate(); err != nil {
		t.Fatalf("old validate: %v", err)
	}
	defaultChainRegistry.mu.Lock()
	defaultChainRegistry.chains["existing"] = old
	defaultChainRegistry.mu.Unlock()

	// Incoming bundle with a new chain.
	fresh := &AttackChain{
		Id: "fresh", Version: 1, Name: "fresh",
		Steps:    []Step{{Id: "y", Kind: StepEmailSent}},
		Teaching: Teaching{PerStep: map[string]string{}},
	}
	if err := fresh.Validate(); err != nil {
		t.Fatalf("fresh validate: %v", err)
	}
	applied, err := ApplyChainBundle(&ChainBundle{Version: 1, Chains: []*AttackChain{fresh}})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(applied) != 1 || applied[0] != "fresh" {
		t.Errorf("applied: got %+v, want [fresh]", applied)
	}
	// Both chains must now be live.
	if GetChain("existing") == nil {
		t.Errorf("apply erased existing chain")
	}
	if GetChain("fresh") == nil {
		t.Errorf("apply did not register fresh chain")
	}
}
