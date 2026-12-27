package models

import (
	"math"
	"sort"
	"strings"
	"time"
)

// RiskScore represents a single recipient's aggregated susceptibility risk
// across every campaign they have participated in.
//
// The score composition is intentionally transparent: every field below
// the raw tallies (Submitted/Clicked/...) is a signed component that
// contributed to Score, so the admin dashboard can render a stacked
// breakdown without re-deriving anything server-side. The additive
// (penalty) signals borrow from PhishSim's click-latency factor
// (JSSCI 2025); the MITRE diversity bonus is novel to GishFlow and
// uses the per-chain ATT&CK tags added in B5.
type RiskScore struct {
	Email            string   `json:"email"`
	FirstName        string   `json:"first_name"`
	LastName         string   `json:"last_name"`
	Position         string   `json:"position"`
	Score            int      `json:"score"`
	Level            string   `json:"level"`
	Campaigns        int      `json:"campaigns"`
	Submitted        int      `json:"submitted"`
	Clicked          int      `json:"clicked"`
	Opened           int      `json:"opened"`
	Reported         int      `json:"reported"`
	Trained          int      `json:"trained"`
	ReportCredits    int      `json:"report_credits"`      // from the report-phish ledger (C9)
	CreditReducedBy  int      `json:"credit_reduced_by"`   // points subtracted from the score by credits
	FastClicks       int      `json:"fast_clicks"`         // campaigns where the click arrived faster than the fast-click threshold
	FastClickAddedBy int      `json:"fast_click_added_by"` // points added by the fast-click signal (PhishSim-inspired)
	MitreCoverage    int      `json:"mitre_coverage"`      // distinct MITRE ATT&CK techniques this user has been simulated against
	MitreReducedBy   int      `json:"mitre_reduced_by"`    // points subtracted by the MITRE-diversity bonus (GishFlow-novel)
	StreakWeeks      int      `json:"streak_weeks"`        // consecutive 7-day windows with ≥1 report credit (Enhancement #5)
	StreakReducedBy  int      `json:"streak_reduced_by"`   // points subtracted by the reporter-streak bonus
	ReporterBadges   []string `json:"reporter_badges"`     // milestone badges earned from cumulative credits
	CurrentBadge     string   `json:"current_badge,omitempty"`
	NextBadgeName    string   `json:"next_badge_name,omitempty"` // for progress-ladder display
	NextBadgeIn      int      `json:"next_badge_in,omitempty"`   // credits still required to earn NextBadgeName
}

// GroupRisk represents the rolled-up risk for a group ("department").
type GroupRisk struct {
	Name         string `json:"name"`
	Score        int    `json:"score"`
	Level        string `json:"level"`
	Members      int    `json:"members"`
	Participants int    `json:"participants"`
}

// Risk scoring weights, applied per campaign a recipient took part in.
const (
	riskSubmit         = 40
	riskClick          = 25
	riskOpen           = 10
	riskReport         = -15
	riskTrained        = -10
	riskMaxPerCampaign = 40
)

// BRS 2.0 signals — additive adjustments applied once per recipient
// (not per campaign) on top of the decayed per-campaign average.
//
// Fast-click penalty is adapted from PhishSim's click-latency factor
// (JSSCI 2025). We use an absolute threshold rather than a per-campaign
// z-score so the signal degrades gracefully when a campaign has only a
// handful of participants (a z-score over N=2 is noise). A click is
// counted as "fast" only when both timestamps are present and the lag
// is strictly positive — this skips legacy results that pre-date
// Result.SendDate and malformed rows where ModifiedDate precedes send.
//
// MITRE diversity bonus is novel to GishFlow: a recipient simulated
// against many distinct ATT&CK techniques has been trained more broadly
// and earns a bounded risk reduction. It composes with — not replaces —
// the existing report-credit reduction so a well-trained reporter is
// recognized twice: for the breadth of exposure and for the act of
// reporting live mail.
const (
	riskFastClickThresholdSeconds  = 30.0
	riskFastClickPointsPerCampaign = 3
	riskFastClickCap               = 12

	riskMitreBonusPerTechnique = 2
	riskMitreBonusCap          = 12
)

// riskHalfLifeDays is how long it takes an isolated risky action to lose half of
// its weight in the current risk score. Recent behaviour therefore dominates,
// and — absent any new failures — a recipient's risk decays over time.
const riskHalfLifeDays = 30.0

// recencyWeight returns a 0..1 multiplier that halves every riskHalfLifeDays of
// age, so older results contribute less to the current risk score.
func recencyWeight(t, now time.Time) float64 {
	ageDays := now.Sub(t).Hours() / 24.0
	if ageDays < 0 {
		ageDays = 0
	}
	return math.Pow(0.5, ageDays/riskHalfLifeDays)
}

// resultContribution returns a single result's risk contribution: the weight of
// the worst action the recipient took, mitigated by reporting and training, and
// floored at zero. Shared by the aggregate and trend calculations.
func resultContribution(r Result) int {
	base := 0
	switch r.Status {
	case EventDataSubmit:
		base = riskSubmit
	case EventClicked:
		base = riskClick
	case EventOpened:
		base = riskOpen
	}
	c := base
	if r.Reported {
		c += riskReport
	}
	if r.Trained {
		c += riskTrained
	}
	if c < 0 {
		c = 0
	}
	return c
}

// chainResultContribution gives chain campaigns a richer severity than the
// three-level resultContribution() scale. A victim who advanced to an
// otp_submitted step is strictly worse off than one who stopped at a
// form_shown, and the aggregate score should reflect that. The weight
// scales linearly from riskOpen at the chain's entry step up to the full
// riskSubmit at its terminal, with a small bump when the terminal step
// captured a sensitive input (password or OTP). Mitigation flags from
// the paired Result (reported / trained) are applied the same way as in
// resultContribution so the chain path stays comparable to the legacy
// score.
//
// Returns 0 (not applicable) when state or chain is nil, which lets
// callers fall through to the status-based resultContribution for
// legacy single-step campaigns without a branch.
func chainResultContribution(state *ChainState, chain *AttackChain, r Result) int {
	if state == nil || chain == nil || len(chain.Steps) == 0 {
		return 0
	}
	depths := stepDepths(chain)
	reached, ok := depths[state.CurrentStep]
	if !ok {
		return 0
	}
	maxDepth := 0
	for _, d := range depths {
		if d > maxDepth {
			maxDepth = d
		}
	}
	base := riskOpen
	if maxDepth > 0 {
		frac := float64(reached) / float64(maxDepth)
		base = int(math.Round(float64(riskOpen) + frac*float64(riskSubmit-riskOpen)))
	}
	if s := chain.StepById(state.CurrentStep); s != nil {
		for _, in := range s.Inputs {
			if in.Type == InputPassword || in.Type == InputOTP {
				base += 5
				break
			}
		}
	}
	c := base
	if r.Reported {
		c += riskReport
	}
	if r.Trained {
		c += riskTrained
	}
	if c < 0 {
		c = 0
	}
	// Cap at riskMaxPerCampaign+10 so the sensitive-input bump cannot
	// overflow 100 after normalization.
	if c > riskMaxPerCampaign+10 {
		c = riskMaxPerCampaign + 10
	}
	return c
}

// riskContributionFor returns the per-result risk contribution, preferring
// the chain-aware weight when a matching ChainState is present and
// falling back to the status-based resultContribution otherwise.
func riskContributionFor(r Result, stateByResult map[int64]*ChainState) int {
	if cs, ok := stateByResult[r.Id]; ok {
		if chain := GetChain(cs.ChainId); chain != nil {
			if c := chainResultContribution(cs, chain, r); c != 0 {
				return c
			}
		}
	}
	return resultContribution(r)
}

// loadChainStatesForResults batch-loads chain states for a slice of
// results so the risk aggregators can look them up in O(1). Returns an
// empty map on any error so callers degrade gracefully to the legacy
// per-result path — a missing chain state is observationally identical
// to the campaign being legacy.
func loadChainStatesForResults(results []Result) map[int64]*ChainState {
	out := map[int64]*ChainState{}
	if len(results) == 0 {
		return out
	}
	ids := make([]int64, 0, len(results))
	for _, r := range results {
		ids = append(ids, r.Id)
	}
	states := []ChainState{}
	if err := db.Where("result_id IN (?)", ids).Find(&states).Error; err != nil {
		return out
	}
	for i := range states {
		out[states[i].ResultId] = &states[i]
	}
	return out
}

// isFastClick reports whether the recipient reacted to the phishing
// email faster than riskFastClickThresholdSeconds. Fast reactions are
// associated with low-scrutiny ("System 1") responses and thus elevated
// susceptibility — this signal is adapted from the click-latency factor
// in PhishSim (JSSCI 2025), simplified to an absolute threshold so it
// still works on campaigns too small for a reliable per-campaign baseline.
//
// Only clicks and data-submits count; a bare EventOpened fires from the
// tracking pixel which can be triggered automatically by an email
// previewer and is a poor indicator of user haste.
func isFastClick(r Result) bool {
	if r.SendDate.IsZero() || r.ModifiedDate.IsZero() {
		return false
	}
	if r.Status != EventClicked && r.Status != EventDataSubmit {
		return false
	}
	latency := r.ModifiedDate.Sub(r.SendDate).Seconds()
	return latency > 0 && latency < riskFastClickThresholdSeconds
}

// collectMitreForResults returns the de-duplicated, sorted set of MITRE
// ATT&CK technique ids that the given results collectively exercised,
// looked up via each result's paired ChainState and the chain registry.
// Legacy single-step campaigns (those with no ChainState) contribute
// nothing. The returned slice is intentionally a slice rather than a
// set so callers can both len() it and surface it verbatim in diagnostic
// responses — the risk aggregator cares only about len().
func collectMitreForResults(results []Result, stateByResult map[int64]*ChainState) []string {
	seen := map[string]bool{}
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
			seen[t] = true
		}
	}
	out := make([]string, 0, len(seen))
	for t := range seen {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// fastClickBonus returns the risk-score points added by the fast-click
// signal — one fixed bump per fast click, capped so a single bad week
// cannot blow past the cap. Separated into its own function so tests
// can pin the formula without reaching into GetUserRiskScores.
func fastClickBonus(fastClicks int) int {
	b := fastClicks * riskFastClickPointsPerCampaign
	if b > riskFastClickCap {
		b = riskFastClickCap
	}
	if b < 0 {
		b = 0
	}
	return b
}

// mitreDiversityBonus returns the risk-score points subtracted by the
// MITRE-diversity signal — fixed credit per unique technique, capped.
// Separated into its own function for the same reason as fastClickBonus.
func mitreDiversityBonus(uniqueTechniques int) int {
	b := uniqueTechniques * riskMitreBonusPerTechnique
	if b > riskMitreBonusCap {
		b = riskMitreBonusCap
	}
	if b < 0 {
		b = 0
	}
	return b
}

// riskLevel maps a 0-100 score to a Low / Medium / High band.
func riskLevel(score int) string {
	switch {
	case score >= 61:
		return "High"
	case score >= 31:
		return "Medium"
	default:
		return "Low"
	}
}

type riskAgg struct {
	rs         RiskScore
	sum        float64
	n          int
	fastClicks int // BRS 2.0: incremented once per fast click across campaigns
}

// GetUserRiskScores computes a 0-100 risk score for every recipient that has
// participated in one of the user's campaigns. Each campaign's contribution
// (worst action, mitigated by reporting/training) is weighted by recency so
// older behaviour fades, then averaged and normalized against the maximum
// possible per-campaign contribution.
func GetUserRiskScores(uid int64) ([]RiskScore, error) {
	results := []Result{}
	err := db.Where("user_id=?", uid).Find(&results).Error
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	byEmail := map[string]*riskAgg{}
	// Load every relevant chain state in one query so the per-result
	// aggregation stays O(n).
	stateByResult := loadChainStatesForResults(results)
	for _, r := range results {
		a, ok := byEmail[r.Email]
		if !ok {
			a = &riskAgg{rs: RiskScore{Email: r.Email}}
			byEmail[r.Email] = a
		}
		// Keep the most recent identifying details.
		a.rs.FirstName = r.FirstName
		a.rs.LastName = r.LastName
		a.rs.Position = r.Position

		// Raw (undecayed) tallies for the informational columns.
		switch r.Status {
		case EventDataSubmit:
			a.rs.Submitted++
		case EventClicked:
			a.rs.Clicked++
		case EventOpened:
			a.rs.Opened++
		}
		if r.Reported {
			a.rs.Reported++
		}
		if r.Trained {
			a.rs.Trained++
		}
		// The score itself decays: an old action counts for less than a recent
		// one, so a recipient's risk falls over time if they stop failing.
		a.sum += float64(riskContributionFor(r, stateByResult)) * recencyWeight(r.ModifiedDate, now)
		a.n++
		a.rs.Campaigns = a.n
		// BRS 2.0 (fast-click): a click arriving unusually quickly after
		// the send indicates low scrutiny — PhishSim-inspired signal.
		if isFastClick(r) {
			a.fastClicks++
		}
	}
	// Report-phish credits (C9) further reduce the computed score —
	// a user who regularly forwards real suspicious mail earns a
	// bounded reduction regardless of simulated-campaign history.
	credits, _ := GetReportCreditCountsByEmail(uid)

	// Enhancement #5 (reporter streak): compute per-reporter streak
	// from the raw ledger timestamps. Grouped by email like the
	// MITRE coverage pass so a single query feeds both. An empty
	// ledger or a DB error yields an empty map — the streak bonus
	// then degrades to zero for every user.
	streakByEmail := map[string]int{}
	ledger := []ReportCredit{}
	if err := db.Where("user_id = ?", uid).Find(&ledger).Error; err == nil {
		tsByEmail := map[string][]time.Time{}
		for _, r := range ledger {
			tsByEmail[r.ReporterEmail] = append(tsByEmail[r.ReporterEmail], r.ReceivedAt)
		}
		for email, ts := range tsByEmail {
			streakByEmail[email] = computeReporterStreak(ts, now)
		}
	}

	// BRS 2.0 (MITRE diversity): precompute the set of ATT&CK techniques
	// each recipient has been exposed to, so a broadly-trained user
	// earns a bounded risk reduction. Grouping results by email once
	// avoids an O(emails * results) scan in the final loop.
	resultsByEmail := map[string][]Result{}
	for _, r := range results {
		resultsByEmail[r.Email] = append(resultsByEmail[r.Email], r)
	}

	scores := make([]RiskScore, 0, len(byEmail))
	for _, a := range byEmail {
		avg := 0.0
		if a.n > 0 {
			avg = a.sum / float64(a.n)
		}
		score := int(math.Round(avg / float64(riskMaxPerCampaign) * 100))

		// BRS 2.0: apply additive adjustments in a fixed order so the
		// per-field *ReducedBy / *AddedBy breakdown stays consistent
		// with the published Score. Order is: raw → +fast-click
		// → -MITRE diversity → -report credit → clamp [0,100].
		fcAdd := fastClickBonus(a.fastClicks)
		score += fcAdd

		mitreTechs := collectMitreForResults(resultsByEmail[a.rs.Email], stateByResult)
		mitreBonus := mitreDiversityBonus(len(mitreTechs))
		score -= mitreBonus

		reduction := reportCreditReductionFor(a.rs.Email, credits)
		score -= reduction

		// Enhancement #5: streak reduction is applied after the
		// credit reduction so the breakdown reads like a stacked
		// bar in the admin UI (volume first, then consistency).
		streak := streakByEmail[strings.ToLower(a.rs.Email)]
		streakReduce := reporterStreakReduction(streak)
		score -= streakReduce

		if score > 100 {
			score = 100
		}
		if score < 0 {
			score = 0
		}
		a.rs.FastClicks = a.fastClicks
		a.rs.FastClickAddedBy = fcAdd
		a.rs.MitreCoverage = len(mitreTechs)
		a.rs.MitreReducedBy = mitreBonus
		a.rs.ReportCredits = credits[a.rs.Email]
		a.rs.CreditReducedBy = reduction
		a.rs.StreakWeeks = streak
		a.rs.StreakReducedBy = streakReduce
		a.rs.ReporterBadges = BadgesFor(credits[a.rs.Email])
		if len(a.rs.ReporterBadges) > 0 {
			a.rs.CurrentBadge = a.rs.ReporterBadges[len(a.rs.ReporterBadges)-1]
		}
		a.rs.NextBadgeName, a.rs.NextBadgeIn = NextBadge(credits[a.rs.Email])
		a.rs.Score = score
		a.rs.Level = riskLevel(score)
		scores = append(scores, a.rs)
	}
	sort.Slice(scores, func(i, j int) bool { return scores[i].Score > scores[j].Score })
	return scores, nil
}

// RiskTrendPoint is one campaign's risk score, used to plot how susceptibility
// changes over time (a falling line means awareness is improving).
type RiskTrendPoint struct {
	CampaignId   int64     `json:"campaign_id"`
	Name         string    `json:"name"`
	Date         time.Time `json:"date"`
	Score        int       `json:"score"`
	Participants int       `json:"participants"`
}

// GetRiskTrend computes a risk score per campaign (same weighting as the
// aggregate score, scoped to that campaign's results) and returns the points in
// chronological order. Campaigns with no results are omitted.
func GetRiskTrend(uid int64) ([]RiskTrendPoint, error) {
	campaigns := []Campaign{}
	if err := db.Where("user_id=?", uid).Find(&campaigns).Error; err != nil {
		return nil, err
	}
	results := []Result{}
	if err := db.Where("user_id=?", uid).Find(&results).Error; err != nil {
		return nil, err
	}
	type agg struct{ sum, n int }
	byCampaign := map[int64]*agg{}
	stateByResult := loadChainStatesForResults(results)
	for _, r := range results {
		a, ok := byCampaign[r.CampaignId]
		if !ok {
			a = &agg{}
			byCampaign[r.CampaignId] = a
		}
		a.sum += riskContributionFor(r, stateByResult)
		a.n++
	}
	points := make([]RiskTrendPoint, 0, len(campaigns))
	for _, c := range campaigns {
		a, ok := byCampaign[c.Id]
		if !ok || a.n == 0 {
			continue
		}
		avg := float64(a.sum) / float64(a.n)
		score := int(math.Round(avg / float64(riskMaxPerCampaign) * 100))
		if score > 100 {
			score = 100
		}
		if score < 0 {
			score = 0
		}
		points = append(points, RiskTrendPoint{
			CampaignId:   c.Id,
			Name:         c.Name,
			Date:         c.CreatedDate,
			Score:        score,
			Participants: a.n,
		})
	}
	sort.Slice(points, func(i, j int) bool { return points[i].Date.Before(points[j].Date) })
	return points, nil
}

// GetGroupRiskScores rolls per-recipient risk up into a score per group. A
// group's score is the average of its members that have participated in at
// least one campaign; groups with no participants are reported as "No data".
func GetGroupRiskScores(uid int64) ([]GroupRisk, error) {
	userScores, err := GetUserRiskScores(uid)
	if err != nil {
		return nil, err
	}
	scoreByEmail := map[string]RiskScore{}
	for _, s := range userScores {
		scoreByEmail[s.Email] = s
	}
	groups, err := GetGroups(uid)
	if err != nil {
		return nil, err
	}
	out := make([]GroupRisk, 0, len(groups))
	for _, g := range groups {
		gr := GroupRisk{Name: g.Name, Members: len(g.Targets), Level: "No data"}
		sum := 0
		for _, t := range g.Targets {
			if s, ok := scoreByEmail[t.Email]; ok {
				sum += s.Score
				gr.Participants++
			}
		}
		if gr.Participants > 0 {
			gr.Score = int(math.Round(float64(sum) / float64(gr.Participants)))
			gr.Level = riskLevel(gr.Score)
		}
		out = append(out, gr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out, nil
}
