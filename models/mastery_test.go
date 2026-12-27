package models

import (
	"math"
	"testing"
	"time"
)

// mastery_test.go — pure-logic tests for the EMA + ladder kernels.
// BuildMastery is DB-bound; it has coverage in the integration suite.

// TestScheduleNextReview_advancesOnCorrect anchors the Leitner
// progression: 3 consecutive correct answers from a fresh start
// must land the user on ladder step 3 (90-day interval).
func TestScheduleNextReview_advancesOnCorrect(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	xs := []obs{
		{at: start, correct: true},
		{at: start.Add(24 * time.Hour), correct: true},
		{at: start.Add(2 * 24 * time.Hour), correct: true},
	}
	step, next := scheduleNextReview(xs)
	if step != 3 {
		t.Errorf("step: got %d, want 3 (advanced to cap)", step)
	}
	wantNext := xs[len(xs)-1].at.AddDate(0, 0, masteryIntervalDays[3])
	if !next.Equal(wantNext) {
		t.Errorf("next review: got %v, want %v", next, wantNext)
	}
}

// TestScheduleNextReview_resetsOnWrong confirms a single wrong
// answer drops the ladder back to step 0. The thesis claim is
// "a miss restarts the schedule" — if the reset ever softened,
// a user failing after 90 days of success would not get a
// prompt recall.
func TestScheduleNextReview_resetsOnWrong(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	xs := []obs{
		{at: start, correct: true},
		{at: start.Add(24 * time.Hour), correct: true},
		{at: start.Add(2 * 24 * time.Hour), correct: false}, // miss
	}
	step, next := scheduleNextReview(xs)
	if step != 0 {
		t.Errorf("step: got %d, want 0 (reset)", step)
	}
	wantNext := xs[len(xs)-1].at.AddDate(0, 0, 1)
	if !next.Equal(wantNext) {
		t.Errorf("next review: got %v, want %v (1 day after miss)", next, wantNext)
	}
}

// TestScheduleNextReview_emptyIsImmediate guards the "no data yet"
// case — the UI shows "schedule now" when the user has never
// answered a quiz.
func TestScheduleNextReview_emptyIsImmediate(t *testing.T) {
	step, next := scheduleNextReview(nil)
	if step != 0 {
		t.Errorf("empty step: got %d, want 0", step)
	}
	// Allow a small window — the function returns time.Now().
	if time.Since(next) > time.Minute {
		t.Errorf("empty next: too far in past: %v", next)
	}
}

// TestEMAProgression_smokes an EMA sanity: three corrects then a
// miss should still land above 0.3 (recent miss tempers but does
// not erase history).
func TestEMAProgression_smokes(t *testing.T) {
	var m float64
	for _, correct := range []bool{true, true, true, false} {
		s := 0.0
		if correct {
			s = 1.0
		}
		m = masteryAlpha*s + (1-masteryAlpha)*m
	}
	if m < 0.3 || m > 0.6 {
		t.Errorf("EMA after TTT-F: got %v, want in [0.3, 0.6]", m)
	}
}

// TestClampFloat01_boundary covers the clamp used in mastery
// render. A NaN mastery (never observed in practice but possible
// if alpha regressed) must clamp to 0 rather than propagating.
func TestClampFloat01_boundary(t *testing.T) {
	cases := map[float64]float64{
		-0.5:         0,
		0:            0,
		0.5:          0.5,
		1:            1,
		1.5:          1,
		math.NaN():   0,
		math.Inf(-1): 0,
		math.Inf(1):  1,
	}
	for in, want := range cases {
		if got := clampFloat01(in); got != want {
			t.Errorf("clamp(%v) = %v, want %v", in, got, want)
		}
	}
}

// TestTagsBelowThreshold_filtersCorrectly locks the helper the
// ADE "mastery_below" rule will use. A nil report must return
// nil (not panic); a non-empty report must return only tags
// strictly below the cutoff.
func TestTagsBelowThreshold_filtersCorrectly(t *testing.T) {
	if got := (*MasteryReport)(nil).TagsBelowThreshold(0.5); got != nil {
		t.Errorf("nil report: got %v, want nil", got)
	}
	rep := &MasteryReport{Tags: []TeachingTagMastery{
		{Tag: "a", Mastery: 0.2},
		{Tag: "b", Mastery: 0.5}, // not strictly below
		{Tag: "c", Mastery: 0.9},
	}}
	got := rep.TagsBelowThreshold(0.5)
	if len(got) != 1 || got[0].Tag != "a" {
		t.Errorf("filter: got %+v, want 1 row with tag 'a'", got)
	}
}
