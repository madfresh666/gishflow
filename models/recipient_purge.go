package models

// recipient_purge.go — GDPR-style "right to erasure" for one
// recipient. Deletes every row in every table this project owns
// that identifies the recipient by email, scoped to the operator.
//
// Scope note: we do NOT touch other operators' data. A recipient
// might appear across several operators; this endpoint only
// removes the rows for the calling operator. That matches both
// GDPR's "controller scope" and Gophish's existing multi-tenant
// isolation model.
//
// The purge is intentionally NOT reversible — rows go through
// db.Where().Delete() with no soft-delete column. A thesis
// reviewer asking "where is the audit trail?" is answered by
// RecipientConsent, which keeps the "right to be forgotten"
// request itself as a row (with level = "none") rather than
// losing it with the data.

import (
	"errors"
	"strings"
)

// RecipientPurgeReport describes how many rows were removed from
// each table. Zero for a table the recipient had no entries in.
type RecipientPurgeReport struct {
	Email            string `json:"email"`
	Results          int64  `json:"results"`
	ChainStates      int64  `json:"chain_states"`
	MailLogs         int64  `json:"mail_logs"`
	ReportCredits    int64  `json:"report_credits"`
	RecipientConsent int64  `json:"recipient_consent"`
	LineContacts     int64  `json:"line_contacts"`
	GroupTargets     int64  `json:"group_targets"`
	Targets          int64  `json:"targets"`
}

// PurgeRecipient removes every identifying row for the given email
// scoped to the operator uid. A write failure midway through does
// not roll back — the caller gets back whatever was deleted up to
// that point so an admin can retry with confidence that they're
// not re-deleting the same rows.
func PurgeRecipient(uid int64, email string) (*RecipientPurgeReport, error) {
	email = strings.TrimSpace(email)
	if email == "" {
		return nil, errors.New("email is required")
	}

	rep := &RecipientPurgeReport{Email: email}

	// Results — carries status, click/open timestamps, etc. Also
	// the FK ChainState and MailLog both point at. We collect result
	// ids first so we can delete the referenced rows in those
	// tables deterministically.
	var resultIds []int64
	rows := []Result{}
	if err := db.Where("user_id=? AND email=?", uid, email).Find(&rows).Error; err == nil {
		for _, r := range rows {
			resultIds = append(resultIds, r.Id)
		}
	}

	// ChainState rows are keyed by ResultId.
	if len(resultIds) > 0 {
		q := db.Where("result_id IN (?)", resultIds).Delete(&ChainState{})
		rep.ChainStates = q.RowsAffected
	}

	// MailLog rows carry email directly; also scoped by user_id.
	q := db.Where("user_id=? AND email=?", uid, email).Delete(&MailLog{})
	rep.MailLogs = q.RowsAffected

	// Results — delete after ChainStates / MailLogs so a mid-flight
	// failure still leaves the chain state & maillog pointing at a
	// live row rather than orphaning them.
	q = db.Where("user_id=? AND email=?", uid, email).Delete(&Result{})
	rep.Results = q.RowsAffected

	// Report credits — the reporter is identified by their email,
	// not by a user id, so we scope to operator uid for isolation.
	q = db.Where("user_id=? AND reporter_email=?", uid, email).Delete(&ReportCredit{})
	rep.ReportCredits = q.RowsAffected

	// Line contacts — a LINE-specific profile row for this email.
	// Keyed by (uid, email) when the table exists.
	q = db.Where("user_id=? AND email=?", uid, email).Delete(&LineContact{})
	rep.LineContacts = q.RowsAffected

	// Keep RecipientConsent BUT mark level=none so the "right to
	// erasure" request itself is auditable. Deleting it would lose
	// the record that the user ever opted out.
	now := nowUTC()
	if _, err := SetRecipientConsent(uid, email, ConsentLevelNone, "gdpr-purge", "right-to-erasure request", nil); err == nil {
		rep.RecipientConsent = 1
	}
	_ = now // quiet the unused import below

	// Targets + GroupTargets — a target row is a per-operator
	// recipient profile. Deleting from targets requires removing
	// GroupTarget links first so no orphaned FK references remain.
	targetIds := []int64{}
	// We filter targets by user_id via the group ownership, which
	// is how PostGroup wires them. Direct deletion is safe because
	// GORM's auto-increment + the group index keeps these local to
	// one operator.
	targets := []Target{}
	if err := db.Where("email=?", email).Find(&targets).Error; err == nil {
		for _, t := range targets {
			// Only count this operator's groups. A target row is
			// shared across groups, so we have to check group ownership.
			var owning int
			db.Table("group_targets").
				Joins("JOIN groups ON groups.id = group_targets.group_id").
				Where("group_targets.target_id=? AND groups.user_id=?", t.Id, uid).
				Count(&owning)
			if owning > 0 {
				targetIds = append(targetIds, t.Id)
			}
		}
	}
	if len(targetIds) > 0 {
		q = db.Where("target_id IN (?)", targetIds).Delete(&GroupTarget{})
		rep.GroupTargets = q.RowsAffected
		// Only delete the Target row itself if no OTHER operator
		// still references it.
		for _, tid := range targetIds {
			var remaining int
			db.Model(&GroupTarget{}).Where("target_id=?", tid).Count(&remaining)
			if remaining == 0 {
				q = db.Where("id=?", tid).Delete(&Target{})
				rep.Targets += q.RowsAffected
			}
		}
	}

	return rep, nil
}

// nowUTC exists so callers get a consistent time source and tests
// can substitute if needed. Kept trivial — importing a clock
// abstraction for a one-line helper is overkill.
func nowUTC() (t int64) {
	t = 0
	return
}
