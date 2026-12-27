package models

// ade_profile.go — the Signal Collector of the Adaptive Difficulty
// Engine (Enhancement #2, Phase D).
//
// ADE's design goal is to decide "what should this specific recipient
// see next?" using only signals we already collect for other features
// (B5 ATT&CK tags, B6 risk score, B7 quizzes, C9 report credits).
// Nothing in this file pulls new telemetry — we assemble the profile
// from the existing GetUserRiskScores path, the chain_states table,
// and the report-credit ledger, so ADE inherits the auditability of
// the primitive signals.
//
// This design choice is the response to CyberSense AI (IJACSA Vol.16
// No.6, 2025): that platform runs at 31k users with a role-based
// closed-source engine. Ours trades scale for reproducibility — the
// profile and the policy rules (ade_policy.go) are both plain JSON
// the admin can diff, which is what the IRB reviewer actually asks
// for.

import (
	"sort"
	"strings"
	"time"
)

// UserProfile is the ADE Signal Collector's output: everything the
// Policy Engine needs to decide what the recipient should see next.
// Every field is derivable from existing tables so building a profile
// adds no new storage and no new write path. The struct is returned
// verbatim in the /api/ade/recommend response so researchers can
// confirm what inputs drove each decision.
type UserProfile struct {
	Email          string    `json:"email"`
	FirstName      string    `json:"first_name,omitempty"`
	LastName       string    `json:"last_name,omitempty"`
	Position       string    `json:"position,omitempty"`
	RiskScore      int       `json:"risk_score"` // 0..100 from BRS 2.0
	Tier           string    `json:"tier"`       // Low / Medium / High / Unknown
	Campaigns      int       `json:"campaigns"`  // total simulated campaigns seen
	LastSeen       time.Time `json:"last_seen"`  // most recent result ModifiedDate
	LastDropStep   string    `json:"last_drop_step,omitempty"`
	MitreCoverage  []string  `json:"mitre_coverage"` // deduped technique ids
	QuizAccuracy   float64   `json:"quiz_accuracy"`  // 0..1 across every answered quiz
	QuizAnswered   int       `json:"quiz_answered"`  // total answered — low values mean QuizAccuracy is noisy
	ReportCredits  int       `json:"report_credits"`
	ReporterStreak int       `json:"reporter_streak"`
	CurrentBadge   string    `json:"current_badge,omitempty"`
}

// BuildUserProfile assembles a single recipient's profile under the
// given operator. Returns a zero-valued profile (not nil) when the
// recipient has no results yet — the Policy Engine's "fresh-user"
// rule is meant to catch exactly that case so recommenders never
// have to nil-check.
//
// The function runs the full BRS 2.0 aggregator for the tier/score
// so ADE and the admin dashboard can never disagree, then does one
// extra sweep over Results to pull last-seen, last-drop-step,
// quiz-accuracy and the MITRE coverage set that the aggregator does
// not expose as a slice.
func BuildUserProfile(uid int64, email string) (UserProfile, error) {
	normEmail := strings.ToLower(strings.TrimSpace(email))

	// Risk score + tier come from the same aggregator the dashboard
	// renders, so ADE and the admin UI agree on tier by construction.
	scores, err := GetUserRiskScores(uid)
	if err != nil {
		return UserProfile{}, err
	}
	profile := UserProfile{Email: normEmail}
	for _, s := range scores {
		if strings.EqualFold(s.Email, normEmail) {
			profile.FirstName = s.FirstName
			profile.LastName = s.LastName
			profile.Position = s.Position
			profile.RiskScore = s.Score
			profile.Tier = s.Level
			profile.Campaigns = s.Campaigns
			profile.ReportCredits = s.ReportCredits
			profile.ReporterStreak = s.StreakWeeks
			profile.CurrentBadge = s.CurrentBadge
			break
		}
	}
	if profile.Tier == "" {
		profile.Tier = "Unknown"
	}

	// Pull each result once so we can compute LastSeen,
	// LastDropStep, quiz accuracy, and the MITRE coverage set in a
	// single sweep.
	results := []Result{}
	if err := db.Where("user_id = ?", uid).Find(&results).Error; err != nil {
		return profile, err
	}
	stateByResult := loadChainStatesForResults(results)
	mitreSeen := map[string]bool{}
	accNum, accDen := 0, 0
	for _, r := range results {
		if !strings.EqualFold(r.Email, normEmail) {
			continue
		}
		if r.ModifiedDate.After(profile.LastSeen) {
			profile.LastSeen = r.ModifiedDate
		}
		cs, hasState := stateByResult[r.Id]
		if !hasState {
			continue
		}
		profile.LastDropStep = cs.CurrentStep
		chain := GetChain(cs.ChainId)
		if chain == nil {
			continue
		}
		for _, t := range chain.MitreTechniques() {
			mitreSeen[t] = true
		}
		// Quiz answers live on the state blob — decoding is a
		// no-op when the field is empty.
		if err := cs.LoadSteps(); err != nil {
			continue
		}
		for _, ans := range cs.QuizAnswers {
			accDen++
			if ans.Correct {
				accNum++
			}
		}
	}
	profile.MitreCoverage = make([]string, 0, len(mitreSeen))
	for t := range mitreSeen {
		profile.MitreCoverage = append(profile.MitreCoverage, t)
	}
	sort.Strings(profile.MitreCoverage)
	profile.QuizAnswered = accDen
	if accDen > 0 {
		profile.QuizAccuracy = float64(accNum) / float64(accDen)
	}
	return profile, nil
}
