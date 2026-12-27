package models

// attack_gaps.go — ATT&CK coverage gap analyzer (third-batch #2).
// Compares the fleet's actual technique coverage against a target
// coverage profile (a hand-curated JSON list of techniques the
// operator wants to drill) and returns:
//   1. Missing techniques — in the profile, absent from fleet.
//   2. Candidate chains that would close each gap.
//
// The profile lives in files/attack_profiles/<name>.json so admins
// can swap it without a rebuild. A default profile covering the
// Initial Access + Credential Access sub-families ships with the
// code. Thesis framing: pairs with the Navigator export (which
// renders coverage as a heat-map) to answer "what do we train
// next?" — a question the heat-map alone can only pose.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/ioutil"
	"path/filepath"
	"sort"
	"strings"
)

// AttackProfile is the target coverage specification. Techniques
// is the list of T#### IDs the operator wants to see drilled;
// Tactics is a parallel list of tactic names for grouping in the
// gap report. An empty Tactics is accepted and surfaces as
// "Uncategorized" in the report.
type AttackProfile struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Techniques  []string `json:"techniques"`
	Tactics     []string `json:"tactics,omitempty"`
}

// GapEntry is one row of the gap report. ChainIds is the set of
// chain ids in the registry that cover this technique; empty when
// the registry has nothing to offer and the operator must author
// a new chain.
type GapEntry struct {
	TechniqueID string   `json:"technique_id"`
	ChainIds    []string `json:"chain_ids"`
}

// GapReport is the full payload the handler returns. Profile echoes
// the loaded spec; Covered lists techniques already drilled (for
// the "we're good here" column); Missing is the actionable gap
// list.
type GapReport struct {
	Profile      AttackProfile `json:"profile"`
	Covered      []string      `json:"covered"`
	Missing      []GapEntry    `json:"missing"`
	FleetTotal   int           `json:"fleet_total"`   // total distinct techniques the fleet has drilled
	ProfileTotal int           `json:"profile_total"` // size of the target profile
	Coverage     float64       `json:"coverage"`      // intersection size / profile size, in [0, 1]
}

// LoadAttackProfile reads a profile JSON from disk. The caller is
// expected to supply a filesystem path (e.g., from a config field);
// failure paths return descriptive errors so a startup log can
// point an admin at the broken file.
func LoadAttackProfile(path string) (*AttackProfile, error) {
	data, err := ioutil.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("attack_gaps: read %q: %w", path, err)
	}
	return ParseAttackProfile(data)
}

// ParseAttackProfile is the pure-parse half of LoadAttackProfile.
// Factored out so tests can exercise it without a tempfile.
func ParseAttackProfile(data []byte) (*AttackProfile, error) {
	p := &AttackProfile{}
	if err := json.Unmarshal(data, p); err != nil {
		return nil, fmt.Errorf("attack_gaps: parse: %w", err)
	}
	if strings.TrimSpace(p.Name) == "" {
		return nil, errors.New("attack_gaps: profile name is required")
	}
	if len(p.Techniques) == 0 {
		return nil, errors.New("attack_gaps: profile must list at least one technique")
	}
	return p, nil
}

// AttackGapsFromProfile computes the gap report. Fleet coverage is
// derived from the DB (every result → chain → MITRE techniques);
// candidate chains for each gap come from the chain registry.
func AttackGapsFromProfile(uid int64, profile *AttackProfile) (*GapReport, error) {
	if profile == nil {
		return nil, errors.New("attack_gaps: profile is required")
	}
	results := []Result{}
	if err := db.Where("user_id=?", uid).Find(&results).Error; err != nil {
		return nil, err
	}
	stateByResult := loadChainStatesForResults(results)
	fleetSet := map[string]struct{}{}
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
			fleetSet[t] = struct{}{}
		}
	}

	profileSet := map[string]struct{}{}
	for _, t := range profile.Techniques {
		profileSet[strings.ToUpper(strings.TrimSpace(t))] = struct{}{}
	}

	// Candidate index: technique → chain ids from the registry.
	candidates := map[string][]string{}
	for _, id := range ListChainIds() {
		chain := GetChain(id)
		if chain == nil {
			continue
		}
		for _, t := range chain.MitreTechniques() {
			candidates[t] = append(candidates[t], id)
		}
	}

	report := &GapReport{
		Profile:      *profile,
		FleetTotal:   len(fleetSet),
		ProfileTotal: len(profileSet),
	}
	hit := 0
	for t := range profileSet {
		if _, ok := fleetSet[t]; ok {
			hit++
			report.Covered = append(report.Covered, t)
		} else {
			entry := GapEntry{TechniqueID: t, ChainIds: append([]string(nil), candidates[t]...)}
			sort.Strings(entry.ChainIds)
			report.Missing = append(report.Missing, entry)
		}
	}
	sort.Strings(report.Covered)
	sort.Slice(report.Missing, func(i, j int) bool { return report.Missing[i].TechniqueID < report.Missing[j].TechniqueID })

	if report.ProfileTotal > 0 {
		report.Coverage = float64(hit) / float64(report.ProfileTotal)
	}
	return report, nil
}

// LoadBundledAttackProfile reads one of the profiles shipping with
// the source tree. Lightweight helper so a startup path does not
// need to compose filepath.Join each time.
func LoadBundledAttackProfile(name string) (*AttackProfile, error) {
	safe := filepath.Base(strings.TrimSpace(name))
	if safe == "" || safe == "." || safe == ".." {
		return nil, errors.New("attack_gaps: invalid profile name")
	}
	if !strings.HasSuffix(safe, ".json") {
		safe += ".json"
	}
	return LoadAttackProfile(filepath.Join("attack_profiles", safe))
}
