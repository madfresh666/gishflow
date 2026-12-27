package models

// experiment.go — A/B experimentation framework (Enhancement #2 in
// the second batch). The framework lets an operator pair two
// chain ids as variants, deterministically assign recipients to
// one variant by a stable hash, and compute two statistical tests
// — chi-square on clicked-vs-not and Welch's t-test on mean
// click-latency — from the raw Results stored by the campaign
// engine. Nothing about the assignment is persisted per recipient;
// the hash is pure so the same (experiment, email) always lands
// in the same bucket.
//
// Why no per-recipient assignment table: a persisted assignment
// invites drift. If an operator changes their mind about the
// assignment function and the stored rows disagree, you can no
// longer reconstruct the experiment from the raw data. The hash
// stays observable (every row is reproducible by hashing again)
// so a thesis reader can verify every allocation independently.

import (
	"errors"
	"hash/fnv"
	"strings"
	"time"
)

// Experiment statuses.
const (
	ExperimentStatusActive    = "active"
	ExperimentStatusConcluded = "concluded"
)

// Variant labels. Deliberately single characters so downstream code
// can colour-code and so they compare cleanly in logs.
const (
	ExperimentVariantA = "A"
	ExperimentVariantB = "B"
)

// Experiment is the persisted row. Hypothesis is free-text so an
// operator can record the research question without being forced
// into a structured field.
type Experiment struct {
	Id              int64      `json:"id"`
	UserId          int64      `json:"user_id" gorm:"column:user_id"`
	Name            string     `json:"name"`
	Hypothesis      string     `json:"hypothesis"`
	VariantAChainId string     `json:"variant_a_chain_id" gorm:"column:variant_a_chain_id"`
	VariantBChainId string     `json:"variant_b_chain_id" gorm:"column:variant_b_chain_id"`
	Status          string     `json:"status"`
	CreatedAt       time.Time  `json:"created_at" gorm:"column:created_at"`
	ConcludedAt     *time.Time `json:"concluded_at,omitempty" gorm:"column:concluded_at"`
}

// TableName pins the GORM table name.
func (Experiment) TableName() string { return "experiments" }

// ErrExperimentNotFound is returned by GetExperiment when the id is
// unknown. The HTTP layer maps it to 404.
var ErrExperimentNotFound = errors.New("experiment not found")

// AssignVariant maps (experimentId, email) deterministically to
// variant "A" or "B". FNV-1a is used because it is a non-crypto
// hash with uniform distribution and a stdlib implementation —
// crypto hashes are overkill and would obscure the paper's
// methodology. The lower bit of the hash decides the variant so
// a one-bit change in either input flips the assignment.
//
// email is lower-cased and trimmed so a user whose address is
// written with different casing in two different campaigns still
// lands in the same variant.
func AssignVariant(experimentId int64, email string) string {
	normalized := strings.ToLower(strings.TrimSpace(email))
	if normalized == "" {
		// Degenerate case — keep behaviour deterministic rather
		// than panicking. The HTTP layer validates email upstream.
		return ExperimentVariantA
	}
	h := fnv.New64a()
	// Mix the id into the hash state first so two experiments with
	// the same recipient set produce different allocations.
	var idBytes [8]byte
	for i := 0; i < 8; i++ {
		idBytes[i] = byte((experimentId >> (8 * i)) & 0xff)
	}
	_, _ = h.Write(idBytes[:])
	_, _ = h.Write([]byte(normalized))
	if h.Sum64()&1 == 0 {
		return ExperimentVariantA
	}
	return ExperimentVariantB
}

// CreateExperiment persists a new experiment. The caller supplies
// the operator uid and the free-text fields; status defaults to
// active and CreatedAt to now.
func CreateExperiment(uid int64, name, hypothesis, chainA, chainB string) (*Experiment, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("name is required")
	}
	chainA = strings.TrimSpace(chainA)
	chainB = strings.TrimSpace(chainB)
	if chainA == "" || chainB == "" {
		return nil, errors.New("both variant chain ids are required")
	}
	if chainA == chainB {
		return nil, errors.New("variant chain ids must differ")
	}
	exp := &Experiment{
		UserId:          uid,
		Name:            name,
		Hypothesis:      strings.TrimSpace(hypothesis),
		VariantAChainId: chainA,
		VariantBChainId: chainB,
		Status:          ExperimentStatusActive,
		CreatedAt:       time.Now().UTC(),
	}
	if err := db.Save(exp).Error; err != nil {
		return nil, err
	}
	return exp, nil
}

// GetExperiment loads a single experiment scoped to the operator.
func GetExperiment(uid, id int64) (*Experiment, error) {
	exp := Experiment{}
	err := db.Where("id=? AND user_id=?", id, uid).First(&exp).Error
	if err != nil {
		if strings.Contains(err.Error(), "record not found") {
			return nil, ErrExperimentNotFound
		}
		return nil, err
	}
	return &exp, nil
}

// ListExperiments returns every experiment owned by the operator,
// newest first. No pagination — the admin dashboard assumes the
// fleet has at most a handful of concurrent experiments.
func ListExperiments(uid int64) ([]Experiment, error) {
	out := []Experiment{}
	err := db.Where("user_id=?", uid).Order("created_at desc").Find(&out).Error
	return out, err
}

// ConcludeExperiment marks an experiment as finished. Idempotent —
// calling it twice just updates ConcludedAt to the later time.
func ConcludeExperiment(uid, id int64) (*Experiment, error) {
	exp, err := GetExperiment(uid, id)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	exp.Status = ExperimentStatusConcluded
	exp.ConcludedAt = &now
	if err := db.Save(exp).Error; err != nil {
		return nil, err
	}
	return exp, nil
}
