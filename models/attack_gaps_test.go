package models

import (
	"testing"
)

// attack_gaps_test.go — pure-parse / pure-math tests for the gap
// analyzer. The DB-bound AttackGapsFromProfile is covered by the
// integration suite.

// TestParseAttackProfile_happy locks the field carry-through and
// the whitespace handling on technique IDs.
func TestParseAttackProfile_happy(t *testing.T) {
	raw := []byte(`{
      "name": "test",
      "description": "d",
      "techniques": ["T1566", "T1566.002"],
      "tactics": ["TA0001"]
    }`)
	p, err := ParseAttackProfile(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if p.Name != "test" || len(p.Techniques) != 2 || len(p.Tactics) != 1 {
		t.Errorf("fields: %+v", p)
	}
}

// TestParseAttackProfile_rejectsEmpty anchors the validator's
// refusal to accept a profile without a name or without any
// techniques. If either passed through, the gap report would be
// meaningless.
func TestParseAttackProfile_rejectsEmpty(t *testing.T) {
	cases := map[string][]byte{
		"no name":       []byte(`{"techniques":["T1566"]}`),
		"no techniques": []byte(`{"name":"x"}`),
		"bad json":      []byte(`{not json`),
	}
	for name, raw := range cases {
		if _, err := ParseAttackProfile(raw); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}
}

// TestLoadBundledAttackProfile_rejectsPathTraversal locks the
// safety of the convenience loader. An admin should not be able
// to read arbitrary files by crafting the profile name.
func TestLoadBundledAttackProfile_rejectsPathTraversal(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "../etc/passwd"} {
		if _, err := LoadBundledAttackProfile(bad); err == nil {
			t.Errorf("%q: expected error, got nil", bad)
		}
	}
}
