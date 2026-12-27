package models

// dashboard.go — read-only aggregate metrics for the fleet overview
// endpoint (Enhancement #5 in the second batch).
//
// Why a separate file: every metric this struct carries is already
// computed somewhere else — risk per user, report-credit totals,
// MITRE coverage, badges — but each of those lives behind a
// per-user call. The dashboard endpoint needs them rolled up across
// the whole fleet, and we want that rollup to happen in one place
// rather than each UI client re-implementing it.
//
// The metrics are intentionally aggregate-only: no PII leaves this
// function. Thesis reviewers reading the endpoint get a one-screen
// health picture of the simulation programme without being handed
// a list of underperforming individuals.

import (
	"sort"
	"strings"
)

// FleetOverview is the shape the dashboard handler returns. Fields
// are chosen to answer four questions a trainer asks weekly:
//
//  1. Where is my fleet's risk (median / level distribution)?
//  2. How broad is our ATT&CK coverage (distinct techniques tested)?
//  3. Who is engaging well (top reporters, badges issued)?
//  4. Is the simulation programme active (campaigns / results)?
//
// Each metric is also derivable from the lower-level endpoints, so
// a researcher who wants raw data can still get it — this struct
// exists as a convenience for the admin UI and as a stable surface
// for the thesis evaluation screenshots.
type FleetOverview struct {
	Participants         int                   `json:"participants"`
	MedianRiskScore      int                   `json:"median_risk_score"`
	RiskLevelCounts      map[string]int        `json:"risk_level_counts"` // level → users at that level
	MitreCoverage        int                   `json:"mitre_coverage"`    // distinct techniques across the fleet
	MitreTechniques      []string              `json:"mitre_techniques"`  // sorted technique list for drill-down
	TotalReportCredits   int                   `json:"total_report_credits"`
	ReportersWithStreaks int                   `json:"reporters_with_streaks"` // reporters whose streak_weeks >= 1
	TopReporters         []ReporterLeaderEntry `json:"top_reporters"`
	BadgeCounts          map[string]int        `json:"badge_counts"` // badge name → users holding it
}

// BuildFleetOverview assembles the rollup from the per-user risk
// scorer and the report-credit ledger. The function is deliberately
// cheap — one risk query, one leaderboard query — so the admin can
// hit it on every dashboard load without pacing.
//
// Edge cases worth noting:
//   - A fleet with zero participants returns an empty struct (not an
//     error). The UI then renders its onboarding state.
//   - Median on an empty list is 0, not undefined — the caller sees
//     a single number in every case.
//   - Risk levels are normalized to the exact strings the risk
//     scorer uses ("Low", "Medium", "High"); we do NOT lower-case
//     them, because the UI filter matches them case-sensitively.
func BuildFleetOverview(uid int64) (*FleetOverview, error) {
	risks, err := GetUserRiskScores(uid)
	if err != nil {
		return nil, err
	}
	overview := &FleetOverview{
		Participants:    len(risks),
		RiskLevelCounts: map[string]int{},
		BadgeCounts:     map[string]int{},
	}
	if len(risks) == 0 {
		// Still fill in the top-reporters slice via the ledger
		// — a fleet might have report credits even if no one has
		// been in a campaign yet.
		if top, err := GetReporterLeaderboard(uid, 10); err == nil {
			overview.TopReporters = top
		}
		return overview, nil
	}

	scores := make([]int, 0, len(risks))
	mitre := map[string]struct{}{}
	for _, r := range risks {
		scores = append(scores, r.Score)
		overview.RiskLevelCounts[r.Level]++
		overview.TotalReportCredits += r.ReportCredits
		if r.StreakWeeks >= 1 {
			overview.ReportersWithStreaks++
		}
		for _, badge := range r.ReporterBadges {
			overview.BadgeCounts[badge]++
		}
		// MitreCoverage on RiskScore is a count, not the slice —
		// fall through to the per-result aggregator for the actual
		// technique set.
	}
	overview.MedianRiskScore = medianInt(scores)

	// MITRE technique set — computed once across every result in
	// the fleet so the dashboard shows real breadth, not the sum of
	// per-user breadths (which would double-count shared campaigns).
	results := []Result{}
	if err := db.Where("user_id=?", uid).Find(&results).Error; err == nil {
		stateByResult := loadChainStatesForResults(results)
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
				mitre[t] = struct{}{}
			}
		}
	}
	overview.MitreCoverage = len(mitre)
	overview.MitreTechniques = sortedKeys(mitre)

	// Top reporters — reuse the leaderboard helper so the dashboard
	// and the /report_credits/leaderboard endpoint cannot disagree.
	// Cap at 10 to keep the overview payload small.
	if top, err := GetReporterLeaderboard(uid, 10); err == nil {
		overview.TopReporters = top
	}

	return overview, nil
}

// medianInt returns the median of an integer slice. For an even-
// length slice it averages the two middle elements and rounds down
// — the dashboard uses this number as a headline metric, so a
// half-integer would read strangely.
func medianInt(xs []int) int {
	if len(xs) == 0 {
		return 0
	}
	sorted := append([]int(nil), xs...)
	sort.Ints(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[mid]
	}
	return (sorted[mid-1] + sorted[mid]) / 2
}

// sortedKeys returns the keys of a set in a stable, case-sensitive
// sorted order. MITRE technique IDs are already upper-case, so a
// plain lex-sort reads naturally.
func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return strings.Compare(out[i], out[j]) < 0 })
	return out
}
