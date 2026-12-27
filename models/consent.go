package models

// consent.go — recipient consent gate (Enhancement #4 in the
// second batch).
//
// Why a separate table: GishFlow identifies recipients by email,
// not by a User id — a recipient can appear in several groups
// across several campaigns while never having a login. Attaching
// consent to the User struct would strand consent for every
// recipient the operator has not promoted to an operator. A thin
// (user_id, email, level) table avoids that and keeps the consent
// record auditable on its own.
//
// Default behaviour: a recipient with no stored row is treated as
// consent level "standard", which authorizes easy and medium
// chains but NOT a chain the active policy marks as "hard". This
// preserves backwards compatibility — existing fleets keep
// running — while making escalated difficulty an opt-in decision
// the operator must record.

import (
	"errors"
	"strings"
	"time"
)

// Consent levels. "none" means the recipient has withdrawn
// participation and no chain may run against them; "standard" is
// the default and allows easy + medium; "high_risk" authorizes the
// full policy including hard chains.
const (
	ConsentLevelNone     = "none"
	ConsentLevelStandard = "standard"
	ConsentLevelHighRisk = "high_risk"
)

// knownConsentLevels is the canonical set the validator accepts.
// A set rather than a slice so lookups are O(1) and typos surface
// at validate-time.
var knownConsentLevels = map[string]struct{}{
	ConsentLevelNone:     {},
	ConsentLevelStandard: {},
	ConsentLevelHighRisk: {},
}

// RecipientConsent is one row of the consent ledger. ExpiresAt is
// a pointer so "no expiry" is distinguishable from "expired at the
// zero time"; a UI showing the latter would be confusing.
type RecipientConsent struct {
	Id        int64      `json:"id"`
	UserId    int64      `json:"user_id" gorm:"column:user_id"`
	Email     string     `json:"email"`
	Level     string     `json:"level"`
	GrantedBy string     `json:"granted_by" gorm:"column:granted_by"`
	GrantedAt time.Time  `json:"granted_at" gorm:"column:granted_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty" gorm:"column:expires_at"`
	Note      string     `json:"note,omitempty"`
}

// TableName pins the GORM table name so the struct can live in a
// camel-cased file without surprising the migrations.
func (RecipientConsent) TableName() string { return "recipient_consents" }

// ErrInvalidConsentLevel is returned by SetRecipientConsent when
// the caller passes an unknown level. Exposed so the HTTP layer
// can translate it to a 400.
var ErrInvalidConsentLevel = errors.New("unknown consent level")

// NormalizeConsentLevel lower-cases + trims the input so callers
// can be lax about casing. An empty string defaults to "standard"
// — writing a blank level into the DB would be a worse surprise
// than silently defaulting.
func NormalizeConsentLevel(level string) string {
	normalized := strings.ToLower(strings.TrimSpace(level))
	if normalized == "" {
		return ConsentLevelStandard
	}
	return normalized
}

// IsKnownConsentLevel reports whether the given string matches one
// of the stable ConsentLevel constants. Callers use this to
// validate request bodies before touching the DB.
func IsKnownConsentLevel(level string) bool {
	_, ok := knownConsentLevels[NormalizeConsentLevel(level)]
	return ok
}

// GetRecipientConsent returns the stored consent row for (uid,
// email), or a synthetic row at the default level when none is
// stored. A nil error alongside a synthetic row means "no stored
// row" — callers who want to distinguish can check Id == 0.
//
// The synthetic row keeps the ADE path short: the matcher can
// always rely on getting a non-nil struct back.
func GetRecipientConsent(uid int64, email string) (*RecipientConsent, error) {
	email = strings.TrimSpace(email)
	if email == "" {
		return defaultConsent(uid, ""), nil
	}
	row := RecipientConsent{}
	err := db.Where("user_id=? AND email=?", uid, email).First(&row).Error
	if err != nil {
		// gorm returns "record not found" for a missing row; we treat
		// that as "no explicit consent, use the default" rather than an
		// error so the ADE caller stays simple.
		if strings.Contains(err.Error(), "record not found") {
			return defaultConsent(uid, email), nil
		}
		return nil, err
	}
	return &row, nil
}

// SetRecipientConsent upserts a consent row. GrantedBy is required
// for the audit trail; callers pass the operator's username so a
// future reviewer can tell who authorized a difficulty escalation.
// Returns the stored row (with its id) so the API handler can echo
// it back.
func SetRecipientConsent(uid int64, email, level, grantedBy, note string, expiresAt *time.Time) (*RecipientConsent, error) {
	level = NormalizeConsentLevel(level)
	if !IsKnownConsentLevel(level) {
		return nil, ErrInvalidConsentLevel
	}
	email = strings.TrimSpace(email)
	if email == "" {
		return nil, errors.New("email is required")
	}
	grantedBy = strings.TrimSpace(grantedBy)
	if grantedBy == "" {
		return nil, errors.New("granted_by is required")
	}

	existing := RecipientConsent{}
	err := db.Where("user_id=? AND email=?", uid, email).First(&existing).Error
	now := time.Now().UTC()
	if err == nil {
		existing.Level = level
		existing.GrantedBy = grantedBy
		existing.GrantedAt = now
		existing.ExpiresAt = expiresAt
		existing.Note = note
		if err := db.Save(&existing).Error; err != nil {
			return nil, err
		}
		return &existing, nil
	}
	if !strings.Contains(err.Error(), "record not found") {
		return nil, err
	}
	fresh := RecipientConsent{
		UserId:    uid,
		Email:     email,
		Level:     level,
		GrantedBy: grantedBy,
		GrantedAt: now,
		ExpiresAt: expiresAt,
		Note:      note,
	}
	if err := db.Save(&fresh).Error; err != nil {
		return nil, err
	}
	return &fresh, nil
}

// EffectiveConsentLevel returns the consent level that actually
// applies right now — the stored level if one exists and has not
// expired, otherwise the default. Separate from GetRecipientConsent
// because the latter is used by the admin UI (which wants the raw
// row, even an expired one, to show a warning); this helper is for
// the gate check inside ADE.
func EffectiveConsentLevel(uid int64, email string) string {
	row, err := GetRecipientConsent(uid, email)
	if err != nil || row == nil {
		return ConsentLevelStandard
	}
	if row.ExpiresAt != nil && !row.ExpiresAt.IsZero() && row.ExpiresAt.Before(time.Now().UTC()) {
		return ConsentLevelStandard
	}
	return row.Level
}

// ConsentAllows reports whether the given level authorizes the
// given chain difficulty. A concise policy:
//
//	level=none       — never
//	level=standard   — easy, medium
//	level=high_risk  — easy, medium, hard
//
// Unknown level values fall back to "standard" semantics; unknown
// difficulties default to "hard" (the strictest branch) so a typo
// in a policy fails closed.
func ConsentAllows(level, difficulty string) bool {
	level = NormalizeConsentLevel(level)
	difficulty = strings.ToLower(strings.TrimSpace(difficulty))
	switch level {
	case ConsentLevelNone:
		return false
	case ConsentLevelHighRisk:
		return true
	case ConsentLevelStandard:
		return difficulty == DifficultyEasy || difficulty == DifficultyMedium
	default:
		return difficulty == DifficultyEasy || difficulty == DifficultyMedium
	}
}

// defaultConsent synthesizes a "no row stored" consent for the
// given email. Id == 0 so callers can distinguish stored rows from
// synthetic ones when they care.
func defaultConsent(uid int64, email string) *RecipientConsent {
	return &RecipientConsent{
		UserId: uid,
		Email:  email,
		Level:  ConsentLevelStandard,
	}
}
