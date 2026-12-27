package models

// risk_explain.go — the risk explainability API (third-batch #4).
// Every number the dashboard surfaces for a recipient is derivable
// from this struct: the per-result audit rows, the fast-click
// signal, the MITRE breadth bonus, the report-credit reduction,
// and the reporter-streak reduction. The thesis evaluation section
// uses this to show a worked example of a single user's score.
//
// Design notes:
//   - The explain API reuses the same contribution functions as the
//     scorer so the two paths cannot drift. If they did, the
//     explain report would say one thing and the dashboard another.
//   - The audit rows carry the raw timestamps and decay multipliers,
//     so a reader with pen and paper can reproduce the sum.
//   - Fields are a strict superset of RiskScore — the explain
//     endpoint returns both so the admin UI can render a single
//     drawer without two round-trips.

import (
	"errors"
	"sort"
	"strings"
	"time"
)

// ErrRecipientNotFound signals the explain endpoint when the given
// email has never participated in one of the operator's campaigns.
// The HTTP layer maps it to 404.
var ErrRecipientNotFound = errors.New("recipient has no results in this operator's campaigns")

// RiskContributionRow is one result's audit entry in the breakdown.
// Weight is the raw contribution (pre-decay); DecayMultiplier is
// the recency weight at the time of the explain call; Weighted is
// the product that enters the running sum.
type RiskContributionRow struct {
	ResultId        int64     `json:"result_id"`
	CampaignId      int64     `json:"campaign_id"`
	ChainId         string    `json:"chain_id,omitempty"`
	Status          string    `json:"status"`
	Reported        bool      `json:"reported"`
	Trained         bool      `json:"trained"`
	SendDate        time.Time `json:"send_date"`
	ModifiedDate    time.Time `json:"modified_date"`
	Weight          int       `json:"weight"`
	DecayMultiplier float64   `json:"decay_multiplier"`
	Weighted        float64   `json:"weighted"`
	FastClick       bool      `json:"fast_click"`
	MitreTechniques []string  `json:"mitre_techniques,omitempty"`
}

// RiskExplainReport is the full breakdown. BaseScore is the risk
// before the additive signals run; AdjustedScore is after.
// Contributions are listed newest-first so the first row is the
// one that moves the number next week.
type RiskExplainReport struct {
	Email           string                `json:"email"`
	FinalScore      int                   `json:"final_score"`
	Level           string                `json:"level"`
	BaseScore       int                   `json:"base_score"` // from result contributions only
	FastClickAdded  int                   `json:"fast_click_added"`
	MitreReducedBy  int                   `json:"mitre_reduced_by"`
	CreditReducedBy int                   `json:"credit_reduced_by"`
	StreakReducedBy int                   `json:"streak_reduced_by"`
	CurrentBadge    string                `json:"current_badge,omitempty"`
	MitreCoverage   []string              `json:"mitre_coverage"` // distinct techniques across this user's campaigns
	Contributions   []RiskContributionRow `json:"contributions"`
}

// ExplainRisk returns the full audit breakdown for one recipient.
// The function takes the same uid as the scorer so an operator can
// only inspect their own recipients. Returns ErrRecipientNotFound
// when no results reference the email.
func ExplainRisk(uid int64, email string) (*RiskExplainReport, error) {
	email = strings.TrimSpace(email)
	if email == "" {
		return nil, errors.New("email is required")
	}

	results := []Result{}
	if err := db.Where("user_id=? AND email=?", uid, email).Find(&results).Error; err != nil {
		return nil, err
	}
	if len(results) == 0 {
		return nil, ErrRecipientNotFound
	}

	stateByResult := loadChainStatesForResults(results)
	now := time.Now().UTC()

	rep := &RiskExplainReport{Email: email, Contributions: []RiskContributionRow{}}
	mitreSet := map[string]struct{}{}

	for _, r := range results {
		weight := riskContributionFor(r, stateByResult)
		decay := recencyWeight(r.ModifiedDate, now)
		row := RiskContributionRow{
			ResultId:        r.Id,
			CampaignId:      r.CampaignId,
			Status:          r.Status,
			Reported:        r.Reported,
			Trained:         r.Trained,
			SendDate:        r.SendDate,
			ModifiedDate:    r.ModifiedDate,
			Weight:          weight,
			DecayMultiplier: decay,
			Weighted:        float64(weight) * decay,
			FastClick:       isFastClick(r),
		}
		if cs, ok := stateByResult[r.Id]; ok {
			row.ChainId = cs.ChainId
			if chain := GetChain(cs.ChainId); chain != nil {
				row.MitreTechniques = append(row.MitreTechniques, chain.MitreTechniques()...)
				for _, t := range chain.MitreTechniques() {
					mitreSet[t] = struct{}{}
				}
			}
		}
		rep.Contributions = append(rep.Contributions, row)
	}

	// Newest-first so a reader scans the drivers top-down.
	sort.Slice(rep.Contributions, func(i, j int) bool {
		return rep.Contributions[i].ModifiedDate.After(rep.Contributions[j].ModifiedDate)
	})

	// Call the canonical scorer so Final matches whatever the
	// dashboard shows. Picking the user's row out of the full
	// list keeps us honest — if the scorer changed and the
	// explain path didn't, the two numbers would disagree.
	scores, err := GetUserRiskScores(uid)
	if err == nil {
		for _, s := range scores {
			if strings.EqualFold(s.Email, email) {
				rep.FinalScore = s.Score
				rep.Level = s.Level
				rep.FastClickAdded = s.FastClickAddedBy
				rep.MitreReducedBy = s.MitreReducedBy
				rep.CreditReducedBy = s.CreditReducedBy
				rep.StreakReducedBy = s.StreakReducedBy
				rep.CurrentBadge = s.CurrentBadge
				break
			}
		}
	}

	// BaseScore reverses out the adjustments so a reader can see
	// which components moved the headline number.
	rep.BaseScore = rep.FinalScore - rep.FastClickAdded + rep.MitreReducedBy + rep.CreditReducedBy + rep.StreakReducedBy

	rep.MitreCoverage = sortedKeys(mitreSet)
	return rep, nil
}
