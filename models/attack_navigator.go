package models

// attack_navigator.go — ATT&CK Navigator layer v4.5 export.
//
// MITRE publishes a free web viewer ("ATT&CK Navigator") that
// consumes a JSON layer file and renders a coloured heat-map on the
// canonical ATT&CK matrix. This module produces that layer file from
// GishFlow data, so a trainer can drop the JSON into Navigator and
// instantly see which techniques their fleet has drilled, and how
// often.
//
// Scope — user and fleet. The user scope renders only the techniques
// a single recipient has encountered in their own history; the fleet
// scope aggregates across every result in the DB. Counts are the
// Navigator "score", which drives the gradient colouring.
//
// Why v4.5 — that is the layer schema the current Navigator release
// understands. Adding fields that only exist in newer specs would
// silently break older Navigator installs, so we stay conservative.

import (
	"fmt"
	"sort"
)

// NavigatorVersions is the triple Navigator uses to decide whether
// the layer file is compatible with the running viewer. The ATT&CK
// version lags one minor behind the latest release intentionally,
// because MITRE publishes the ATT&CK dataset in Navigator about a
// month after each ATT&CK release.
type NavigatorVersions struct {
	Attack    string `json:"attack"`
	Navigator string `json:"navigator"`
	Layer     string `json:"layer"`
}

// NavigatorGradient configures the colour ramp Navigator applies to
// the per-technique scores. Two anchor colours are enough for a
// usable heat-map; a thesis reviewer who wants a different ramp
// edits these two values.
type NavigatorGradient struct {
	Colors   []string `json:"colors"`
	MinValue int      `json:"minValue"`
	MaxValue int      `json:"maxValue"`
}

// NavigatorTechnique is one entry in the layer's techniques array.
// Score drives colour; comment carries the human context GishFlow
// can derive (e.g., "2 campaigns, 5 users impacted").
type NavigatorTechnique struct {
	TechniqueID string `json:"techniqueID"`
	Score       int    `json:"score"`
	Color       string `json:"color,omitempty"`
	Comment     string `json:"comment,omitempty"`
	Enabled     bool   `json:"enabled"`
}

// NavigatorLayer is the top-level document Navigator loads. The
// field ordering is chosen to match MITRE's own sample layers so a
// diff against those samples is a one-glance review.
type NavigatorLayer struct {
	Name                          string               `json:"name"`
	Versions                      NavigatorVersions    `json:"versions"`
	Domain                        string               `json:"domain"`
	Description                   string               `json:"description,omitempty"`
	Techniques                    []NavigatorTechnique `json:"techniques"`
	Gradient                      NavigatorGradient    `json:"gradient"`
	LegendItems                   []struct{}           `json:"legendItems"`
	ShowTacticRowBackground       bool                 `json:"showTacticRowBackground"`
	TacticRowBackground           string               `json:"tacticRowBackground"`
	SelectTechniquesAcrossTactics bool                 `json:"selectTechniquesAcrossTactics"`
	SelectSubtechniquesWithParent bool                 `json:"selectSubtechniquesWithParent"`
}

// navigatorBaseLayer returns a layer pre-populated with all the
// cosmetic fields Navigator expects. Callers fill in Name,
// Description, and Techniques.
func navigatorBaseLayer() NavigatorLayer {
	return NavigatorLayer{
		Versions: NavigatorVersions{
			Attack:    "14",
			Navigator: "4.9",
			Layer:     "4.5",
		},
		Domain: "enterprise-attack",
		Gradient: NavigatorGradient{
			Colors:   []string{"#ffffff", "#ff6666"},
			MinValue: 0,
			MaxValue: 10,
		},
		LegendItems:                   []struct{}{},
		TacticRowBackground:           "#dddddd",
		SelectTechniquesAcrossTactics: true,
	}
}

// BuildUserNavigatorLayer renders a layer that highlights every
// technique the user has been exposed to through phishing results.
// Score = distinct campaigns that drilled the technique on this
// user. A technique missing from the registry's chains contributes
// zero, so an admin-only technique that only lives in a quiz does
// not pollute the heat-map.
//
// The function is DB-bound (it reads results via loadChainStates…),
// so the test coverage for it lives in the integration suite. This
// package-level tests exercise the pure render path with
// BuildNavigatorLayerFromCounts.
func BuildUserNavigatorLayer(uid int64, email string) (NavigatorLayer, error) {
	results := []Result{}
	if err := db.Where("user_id=? AND email=?", uid, email).Find(&results).Error; err != nil {
		return NavigatorLayer{}, fmt.Errorf("navigator: load results: %w", err)
	}
	stateByResult := loadChainStatesForResults(results)

	counts := map[string]int{}
	for _, r := range results {
		cs, ok := stateByResult[r.Id]
		if !ok {
			continue
		}
		chain := GetChain(cs.ChainId)
		if chain == nil {
			continue
		}
		for _, t := range chain.MitreTechniques() {
			counts[t]++
		}
	}
	return BuildNavigatorLayerFromCounts(
		fmt.Sprintf("GishFlow — %s", email),
		fmt.Sprintf("ATT&CK techniques this recipient has been drilled on. Generated by GishFlow for %s.", email),
		counts,
	), nil
}

// BuildFleetNavigatorLayer aggregates technique counts across every
// result in the DB. Score = distinct campaigns that exercised the
// technique. The output is suitable for a "where are we blind?"
// coverage review.
func BuildFleetNavigatorLayer() (NavigatorLayer, error) {
	results := []Result{}
	if err := db.Find(&results).Error; err != nil {
		return NavigatorLayer{}, fmt.Errorf("navigator: load results: %w", err)
	}
	stateByResult := loadChainStatesForResults(results)

	// Dedup per campaign so a campaign that drilled 50 users on the
	// same technique counts once — fleet breadth, not fleet depth.
	// A separate per-user layer serves the "how many times did X
	// see Y" question; mixing the two confuses the heat-map.
	perCampaign := map[string]map[int64]bool{}
	for _, r := range results {
		cs, ok := stateByResult[r.Id]
		if !ok {
			continue
		}
		chain := GetChain(cs.ChainId)
		if chain == nil {
			continue
		}
		for _, t := range chain.MitreTechniques() {
			if _, exists := perCampaign[t]; !exists {
				perCampaign[t] = map[int64]bool{}
			}
			perCampaign[t][r.CampaignId] = true
		}
	}
	counts := map[string]int{}
	for t, campaigns := range perCampaign {
		counts[t] = len(campaigns)
	}
	return BuildNavigatorLayerFromCounts(
		"GishFlow — fleet coverage",
		"ATT&CK techniques exercised across every campaign in GishFlow. Score = distinct campaigns per technique.",
		counts,
	), nil
}

// BuildNavigatorLayerFromCounts is the pure rendering helper that
// turns a technique→count map into a layer. Factored out so the
// unit tests can exercise sorting, max-value derivation, and the
// comment rendering without touching the DB.
func BuildNavigatorLayerFromCounts(name, description string, counts map[string]int) NavigatorLayer {
	layer := navigatorBaseLayer()
	layer.Name = name
	layer.Description = description

	techs := make([]NavigatorTechnique, 0, len(counts))
	maxScore := 0
	for id, c := range counts {
		if c > maxScore {
			maxScore = c
		}
		techs = append(techs, NavigatorTechnique{
			TechniqueID: id,
			Score:       c,
			Comment:     fmt.Sprintf("Observed in %d campaign(s).", c),
			Enabled:     true,
		})
	}
	// Deterministic order so the output diffs cleanly between runs.
	// Navigator does not require ordering, but a thesis reviewer
	// comparing two exports appreciates it.
	sort.Slice(techs, func(i, j int) bool { return techs[i].TechniqueID < techs[j].TechniqueID })
	layer.Techniques = techs

	// Keep the gradient sized to the actual range. If all scores
	// are zero or the input is empty, leave the default (0..10) so
	// Navigator still renders a legend.
	if maxScore > 0 {
		layer.Gradient.MaxValue = maxScore
	}
	return layer
}
