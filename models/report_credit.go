package models

// report_credit.go is the thesis's C9 feature: a lightweight ledger of
// phish-report credits. One row is appended whenever a real end-user
// forwards a suspicious email to the organization's report-phish
// address; the risk score subtracts a small amount per credit so
// consistent reporters see their susceptibility score fall.
//
// The ledger is deliberately append-only — correcting a false credit
// means appending a correction row, not editing in place, so the audit
// trail stays reconstructible for the thesis evaluation.

import (
	"errors"
	"net/mail"
	"sort"
	"strings"
	"time"
)

// ReportCredit is one appended entry in the report-phish ledger.
type ReportCredit struct {
	Id            int64     `json:"id" gorm:"column:id;primary_key"`
	UserId        int64     `json:"user_id"`
	ReporterEmail string    `json:"reporter_email"`
	Subject       string    `json:"subject"`
	Source        string    `json:"source"` // "api", "imap", "manual"
	ReceivedAt    time.Time `json:"received_at"`
}

// TableName tells gorm which table this struct maps to.
func (ReportCredit) TableName() string { return "report_credits" }

// Valid report sources. Anything else is rejected at create time so the
// column stays query-friendly.
const (
	ReportSourceAPI    = "api"
	ReportSourceIMAP   = "imap"
	ReportSourceManual = "manual"
)

var validReportSources = map[string]bool{
	ReportSourceAPI:    true,
	ReportSourceIMAP:   true,
	ReportSourceManual: true,
}

// CreateReportCredit persists one credit. Both reporter_email and
// source are required; the caller supplies received_at so backfills
// from IMAP (where the mail's received date is the truth) stay faithful.
func CreateReportCredit(rc *ReportCredit) error {
	rc.ReporterEmail = strings.TrimSpace(strings.ToLower(rc.ReporterEmail))
	if _, err := mail.ParseAddress(rc.ReporterEmail); err != nil {
		return errors.New("report_credit: reporter_email must be a valid address")
	}
	if !validReportSources[rc.Source] {
		return errors.New("report_credit: source must be one of api, imap, manual")
	}
	if rc.ReceivedAt.IsZero() {
		rc.ReceivedAt = time.Now().UTC()
	}
	return db.Create(rc).Error
}

// GetReportCredits returns every credit the given operator owns, most
// recent first. Powers the admin-UI dashboard and the API listing.
func GetReportCredits(uid int64) ([]ReportCredit, error) {
	rows := []ReportCredit{}
	if err := db.Where("user_id = ?", uid).Order("received_at desc").Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

// GetReportCreditCountsByEmail returns the number of credits per
// reporter_email for a given operator. Used by the risk aggregator and
// by the admin dashboard.
func GetReportCreditCountsByEmail(uid int64) (map[string]int, error) {
	rows := []ReportCredit{}
	if err := db.Where("user_id = ?", uid).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, r := range rows {
		out[r.ReporterEmail]++
	}
	return out, nil
}

// reportCreditRiskReduction is subtracted from a user's risk score per
// recorded credit, capped so the score cannot be driven arbitrarily
// negative by someone spamming the mailbox.
const (
	reportCreditPointsPer = 5
	reportCreditCap       = 30
)

// reportCreditReductionFor returns the risk-score reduction a reporter
// has earned from the report-phish ledger. Callers blend this with the
// per-campaign contribution — see GetUserRiskScores.
func reportCreditReductionFor(email string, counts map[string]int) int {
	n, ok := counts[strings.ToLower(email)]
	if !ok {
		return 0
	}
	reduction := n * reportCreditPointsPer
	if reduction > reportCreditCap {
		reduction = reportCreditCap
	}
	return reduction
}

// --------------------------------------------------------------------
// Enhancement #5 — Gamification signals built on the report ledger.
//
// The report-phish ledger already rewards volume; this group adds
// *consistency* (streak) and *milestone* (badges) signals so the
// awareness programme can nudge the long-tail of occasional reporters
// into regular reporters. This is the response to the RL simulator
// paper (ICAIR 2025): their gamification sits detached from the risk
// model — here we wire a bounded streak bonus directly into the
// auditable scoring formula, and keep the badges as pure metadata so
// the display layer can celebrate milestones without inflating risk.
// --------------------------------------------------------------------

// Reporter badge tiers. Ordered so the highest-earned badge is the
// last entry in the returned slice.
const (
	ReporterBadgeFirstReport = "First Report"
	ReporterBadgeReporter    = "Reporter"
	ReporterBadgeVigilant    = "Vigilant"
	ReporterBadgeGuardian    = "Guardian"
	ReporterBadgeChampion    = "Champion"
)

// badgeTiers defines the minimum credit count required for each tier.
// Kept as a slice (not a map) so iteration order is stable — the
// admin dashboard renders them in this order.
var badgeTiers = []struct {
	name     string
	minCount int
}{
	{ReporterBadgeFirstReport, 1},
	{ReporterBadgeReporter, 5},
	{ReporterBadgeVigilant, 15},
	{ReporterBadgeGuardian, 30},
	{ReporterBadgeChampion, 60},
}

// BadgesFor returns every badge the given credit count qualifies for,
// in increasing-tier order. Callers typically display the last one as
// the "current" badge and the full list for a progress ladder UI.
func BadgesFor(credits int) []string {
	out := make([]string, 0, len(badgeTiers))
	for _, b := range badgeTiers {
		if credits >= b.minCount {
			out = append(out, b.name)
		}
	}
	return out
}

// NextBadge returns the next unearned badge and the credit count still
// required to earn it. Empty name + zero remaining when every badge
// has been earned. Powers the "4 more reports to Guardian!" nudge.
func NextBadge(credits int) (name string, remaining int) {
	for _, b := range badgeTiers {
		if credits < b.minCount {
			return b.name, b.minCount - credits
		}
	}
	return "", 0
}

// Reporter streak — how many consecutive 7-day windows (ending now)
// contain at least one credit. The threshold keeps the signal
// forgiving of weekends and short holidays, without rewarding a
// reporter who filed one credit six months ago.
//
// reporterStreakPointsPerWeek: each week in the current streak hides
// one additional point of risk. The cap is deliberately smaller than
// reportCreditCap so volume reporting remains the dominant signal,
// and streak is the tiebreaker between two equally-productive
// reporters.
const (
	reporterStreakWindowDays       = 7
	reporterStreakPointsPerWeek    = 1
	reporterStreakCap              = 6
	reporterStreakMaxLookbackWeeks = 52 // guard against unbounded iteration
)

// computeReporterStreak returns the number of consecutive
// reporterStreakWindowDays-long windows ending at `now` that contain
// at least one credit in `received`. Zero when `received` is empty or
// when there is any gap longer than one window.
//
// The input does not need to be sorted — the function scans it
// linearly to assign each timestamp to a window bucket, then counts
// the longest run that starts at window 0. This keeps hot-path cost
// at O(len(received)) and leaves sorting to the caller when they need
// it for other reasons.
func computeReporterStreak(received []time.Time, now time.Time) int {
	if len(received) == 0 {
		return 0
	}
	windowSec := float64(reporterStreakWindowDays) * 24 * 3600
	// occupied[w] = true when at least one credit fell inside the
	// window [now - (w+1)*window, now - w*window). Window 0 is the
	// week ending now; window 1 is the week before that; etc.
	occupied := map[int]bool{}
	for _, t := range received {
		if t.IsZero() || t.After(now) {
			continue
		}
		age := now.Sub(t).Seconds()
		w := int(age / windowSec)
		if w < 0 {
			w = 0
		}
		if w >= reporterStreakMaxLookbackWeeks {
			continue
		}
		occupied[w] = true
	}
	streak := 0
	for w := 0; w < reporterStreakMaxLookbackWeeks; w++ {
		if !occupied[w] {
			break
		}
		streak++
	}
	return streak
}

// reporterStreakReduction converts a streak length into the bounded
// risk-score reduction. Shares the clamp-at-zero contract with the
// other *Reduction helpers so callers can add unconditionally.
func reporterStreakReduction(streakWeeks int) int {
	b := streakWeeks * reporterStreakPointsPerWeek
	if b > reporterStreakCap {
		b = reporterStreakCap
	}
	if b < 0 {
		b = 0
	}
	return b
}

// GetReporterStreak returns the current streak length for the given
// reporter under the given operator. Zero when the reporter has never
// filed a credit. Powers the admin dashboard streak column and the
// risk aggregator's streak bonus.
func GetReporterStreak(uid int64, email string) (int, error) {
	rows := []ReportCredit{}
	normEmail := strings.ToLower(strings.TrimSpace(email))
	if err := db.Where("user_id = ? AND reporter_email = ?", uid, normEmail).Find(&rows).Error; err != nil {
		return 0, err
	}
	received := make([]time.Time, 0, len(rows))
	for _, r := range rows {
		received = append(received, r.ReceivedAt)
	}
	return computeReporterStreak(received, time.Now().UTC()), nil
}

// ReporterLeaderEntry is one row of the reporter leaderboard — the
// public-facing summary used by the admin dashboard ranking widget.
// Intentionally does not include per-credit detail; callers that need
// the ledger can hit GetReportCredits directly.
type ReporterLeaderEntry struct {
	ReporterEmail string   `json:"reporter_email"`
	Credits       int      `json:"credits"`
	StreakWeeks   int      `json:"streak_weeks"`
	Badges        []string `json:"badges"`
	CurrentBadge  string   `json:"current_badge,omitempty"`
}

// GetReporterLeaderboard returns the top-N reporters for the operator,
// ranked first by credit count and then (as a tiebreaker) by streak.
// Limit is clamped to [1, 100] so a slow query from a malformed admin
// request cannot stall the dashboard.
func GetReporterLeaderboard(uid int64, limit int) ([]ReporterLeaderEntry, error) {
	if limit < 1 {
		limit = 10
	}
	if limit > 100 {
		limit = 100
	}
	rows := []ReportCredit{}
	if err := db.Where("user_id = ?", uid).Find(&rows).Error; err != nil {
		return nil, err
	}
	byEmail := map[string][]time.Time{}
	for _, r := range rows {
		byEmail[r.ReporterEmail] = append(byEmail[r.ReporterEmail], r.ReceivedAt)
	}
	now := time.Now().UTC()
	entries := make([]ReporterLeaderEntry, 0, len(byEmail))
	for email, ts := range byEmail {
		credits := len(ts)
		badges := BadgesFor(credits)
		current := ""
		if len(badges) > 0 {
			current = badges[len(badges)-1]
		}
		entries = append(entries, ReporterLeaderEntry{
			ReporterEmail: email,
			Credits:       credits,
			StreakWeeks:   computeReporterStreak(ts, now),
			Badges:        badges,
			CurrentBadge:  current,
		})
	}
	// Sort by credits DESC, then streak DESC, then email ASC for determinism.
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Credits != entries[j].Credits {
			return entries[i].Credits > entries[j].Credits
		}
		if entries[i].StreakWeeks != entries[j].StreakWeeks {
			return entries[i].StreakWeeks > entries[j].StreakWeeks
		}
		return entries[i].ReporterEmail < entries[j].ReporterEmail
	})
	if len(entries) > limit {
		entries = entries[:limit]
	}
	return entries, nil
}
