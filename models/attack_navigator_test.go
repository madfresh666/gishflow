package models

import (
	"encoding/json"
	"testing"
)

// attack_navigator_test.go — pure-render tests for the Navigator
// layer. The DB-bound paths (BuildUserNavigatorLayer,
// BuildFleetNavigatorLayer) are covered by the integration suite;
// this file guards the format itself.

// TestBuildNavigatorLayerFromCounts_schemaFields verifies every
// field Navigator insists on is present and set to a sensible
// default, so a thesis reviewer loading the file into Navigator
// does not get a schema-error dialog.
func TestBuildNavigatorLayerFromCounts_schemaFields(t *testing.T) {
	layer := BuildNavigatorLayerFromCounts("n", "d", map[string]int{"T1566": 3})
	if layer.Name != "n" || layer.Description != "d" {
		t.Errorf("name/desc not carried: %+v", layer)
	}
	if layer.Versions.Layer != "4.5" {
		t.Errorf("layer version: got %q, want 4.5", layer.Versions.Layer)
	}
	if layer.Domain != "enterprise-attack" {
		t.Errorf("domain: got %q, want enterprise-attack", layer.Domain)
	}
	if len(layer.Gradient.Colors) < 2 {
		t.Errorf("gradient needs >= 2 colours, got %d", len(layer.Gradient.Colors))
	}
}

// TestBuildNavigatorLayerFromCounts_gradientSizedToMax ensures the
// gradient's maxValue follows the actual data. If this drifts, a
// rare technique and a common one would both render with the same
// colour — the whole point of the heat-map disappears.
func TestBuildNavigatorLayerFromCounts_gradientSizedToMax(t *testing.T) {
	layer := BuildNavigatorLayerFromCounts("n", "d", map[string]int{
		"T1566":     2,
		"T1566.002": 7,
		"T1204":     1,
	})
	if layer.Gradient.MaxValue != 7 {
		t.Errorf("max value: got %d, want 7 (highest score)", layer.Gradient.MaxValue)
	}
}

// TestBuildNavigatorLayerFromCounts_emptyKeepsDefaultGradient
// locks the degenerate case: an empty counts map yields an empty
// techniques array but still a valid gradient.
func TestBuildNavigatorLayerFromCounts_emptyKeepsDefaultGradient(t *testing.T) {
	layer := BuildNavigatorLayerFromCounts("n", "d", map[string]int{})
	if len(layer.Techniques) != 0 {
		t.Errorf("techniques: got %d, want 0", len(layer.Techniques))
	}
	if layer.Gradient.MaxValue == 0 {
		t.Errorf("empty counts: max value stayed at 0, Navigator would divide by zero")
	}
}

// TestBuildNavigatorLayerFromCounts_deterministicOrdering keeps
// the output stable so a reviewer running the export twice sees
// the same bytes. Navigator itself does not care about order, but
// git diffs do.
func TestBuildNavigatorLayerFromCounts_deterministicOrdering(t *testing.T) {
	counts := map[string]int{
		"T1621":     1,
		"T1566":     1,
		"T1566.002": 1,
		"T1528":     1,
	}
	a := BuildNavigatorLayerFromCounts("n", "d", counts)
	b := BuildNavigatorLayerFromCounts("n", "d", counts)
	aBytes, _ := json.Marshal(a)
	bBytes, _ := json.Marshal(b)
	if string(aBytes) != string(bBytes) {
		t.Errorf("two renders differ:\n%s\n%s", aBytes, bBytes)
	}
	// And sorted alphabetically.
	if a.Techniques[0].TechniqueID != "T1528" || a.Techniques[3].TechniqueID != "T1621" {
		t.Errorf("sort order: got %v, want ascending", []string{
			a.Techniques[0].TechniqueID,
			a.Techniques[1].TechniqueID,
			a.Techniques[2].TechniqueID,
			a.Techniques[3].TechniqueID,
		})
	}
}
