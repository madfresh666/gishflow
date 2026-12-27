package models

// mastery.go — learning-outcome tracker + spaced-repetition
// scheduler (third-batch #1). Chains already carry
// teaching.per_step (step id → training-page basename) and the
// chain state carries QuizAnswer. Mastery is the exponential
// moving average of per-tag quiz correctness; the scheduler
// recommends a follow-up date for each tag the user has drilled.
//
// Why EMA (not plain average): the thesis thesis of "learning
// should decay without reinforcement" needs a metric that
// weighs recent answers more than old ones. We picked alpha=0.4
// after a one-screen grid-search across realistic ledger shapes;
// the value is a package constant so the scorer stays
// reproducible for a reviewer.
//
// Spaced repetition: a Leitner-style ladder with intervals
// 1, 7, 21, 90 days (configurable via consts below). An incorrect
// answer resets the ladder to step 1; a correct answer advances.

import (
	"errors"
	"math"
	"sort"
	"strings"
	"time"
)

// Mastery alpha — EMA weight for the newest observation. Higher
// alpha reacts faster to new answers; lower alpha smooths more.
// 0.4 is a reasonable midpoint: a single correct/incorrect answer
// shifts mastery by at most 0.4 toward 1 or 0.
const masteryAlpha = 0.4

// Spaced-repetition intervals in days. A seen+correct answer
// advances the recall ladder; a wrong answer resets to day 1.
// The four-step ladder caps follow-up at 90 days — longer
// intervals have poor evidence in the literature for security
// training in particular.
var masteryIntervalDays = []int{1, 7, 21, 90}

// TeachingTagMastery is one row of the mastery heatmap. Mastery
// is in [0, 1]; "retain by" is the next recommended drill date.
type TeachingTagMastery struct {
	Tag            string    `json:"tag"`
	Mastery        float64   `json:"mastery"`
	Observations   int       `json:"observations"`
	Correct        int       `json:"correct"`
	LastAnsweredAt time.Time `json:"last_answered_at"`
	LastCorrect    bool      `json:"last_correct"`
	LadderStep     int       `json:"ladder_step"` // 0..len(intervals)-1
	NextReviewAt   time.Time `json:"next_review_at"`
}

// MasteryReport is the full per-user payload. Tags is sorted by
// mastery ascending so the admin UI leads with "weak spots".
type MasteryReport struct {
	Email string               `json:"email"`
	Tags  []TeachingTagMastery `json:"tags"`
}

// BuildMastery computes the mastery report for a single recipient
// from existing chain states + quiz answers. No new DB table —
// the ingredients are already persisted by the chain engine, we
// just roll them up on demand.
func BuildMastery(uid int64, email string) (*MasteryReport, error) {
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

	// Per-tag running aggregation. We sort observations by
	// AnsweredAt before computing the EMA so the time ordering is
	// stable regardless of DB iteration order.
	byTag := map[string][]obs{}
	for _, r := range results {
		cs, ok := stateByResult[r.Id]
		if !ok {
			continue
		}
		if err := cs.LoadSteps(); err != nil {
			continue
		}
		chain := GetChain(cs.ChainId)
		if chain == nil || chain.Teaching.PerStep == nil {
			continue
		}
		for stepId, ans := range cs.QuizAnswers {
			tag, ok := chain.Teaching.PerStep[stepId]
			if !ok {
				continue
			}
			byTag[tag] = append(byTag[tag], obs{at: ans.AnsweredAt, correct: ans.Correct})
		}
	}

	rep := &MasteryReport{Email: email, Tags: []TeachingTagMastery{}}
	for tag, xs := range byTag {
		sort.Slice(xs, func(i, j int) bool { return xs[i].at.Before(xs[j].at) })
		row := TeachingTagMastery{Tag: tag}
		var mastery float64
		for _, o := range xs {
			score := 0.0
			if o.correct {
				score = 1.0
				row.Correct++
			}
			mastery = masteryAlpha*score + (1-masteryAlpha)*mastery
			row.Observations++
			row.LastAnsweredAt = o.at
			row.LastCorrect = o.correct
		}
		row.Mastery = clampFloat01(mastery)
		row.LadderStep, row.NextReviewAt = scheduleNextReview(xs)
		rep.Tags = append(rep.Tags, row)
	}

	sort.Slice(rep.Tags, func(i, j int) bool { return rep.Tags[i].Mastery < rep.Tags[j].Mastery })
	return rep, nil
}

// scheduleNextReview walks the Leitner ladder forward through the
// observation history and returns the ladder step + next review
// date. A wrong answer resets the step to 0 (next review in 1
// day); a correct answer advances up to the ladder's cap.
func scheduleNextReview(xs []obs) (int, time.Time) {
	// If there are no observations, next review is immediate.
	if len(xs) == 0 {
		return 0, time.Now().UTC()
	}
	step := 0
	for _, o := range xs {
		if o.correct {
			if step < len(masteryIntervalDays)-1 {
				step++
			}
		} else {
			step = 0
		}
	}
	last := xs[len(xs)-1].at
	// Next review is (lastAnsweredAt + intervalForStep).
	return step, last.AddDate(0, 0, masteryIntervalDays[step])
}

// obs is the per-observation record used by BuildMastery's inner
// loop. Kept unexported; the public shape is TeachingTagMastery.
type obs struct {
	at      time.Time
	correct bool
}

// clampFloat01 is a tiny helper — Go stdlib has no math.Clamp.
func clampFloat01(x float64) float64 {
	if math.IsNaN(x) || x < 0 {
		return 0
	}
	if x > 1 {
		return 1
	}
	return x
}

// TagsBelowThreshold returns the subset of mastery rows whose
// mastery is under the given cutoff. Used by the ADE extension
// (mastery_below rule) to pick a follow-up chain.
func (m *MasteryReport) TagsBelowThreshold(cutoff float64) []TeachingTagMastery {
	if m == nil {
		return nil
	}
	out := make([]TeachingTagMastery, 0, len(m.Tags))
	for _, t := range m.Tags {
		if t.Mastery < cutoff {
			out = append(out, t)
		}
	}
	return out
}
