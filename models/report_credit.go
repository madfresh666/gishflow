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
