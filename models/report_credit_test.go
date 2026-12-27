package models

import (
	"testing"
	"time"
)

// TestReportCreditReductionFor_capsReduction keeps a spammy mailbox
// from driving a score arbitrarily negative — the cap is a hard limit
// the risk aggregator must observe.
func TestReportCreditReductionFor_capsReduction(t *testing.T) {
	counts := map[string]int{"u@example.com": 20}
	got := reportCreditReductionFor("u@example.com", counts)
	if got != reportCreditCap {
		t.Fatalf("expected cap %d, got %d", reportCreditCap, got)
	}
}

// TestReportCreditReductionFor_perCreditScaling covers the common
// case: linear in credit count until the cap hits.
func TestReportCreditReductionFor_perCreditScaling(t *testing.T) {
	counts := map[string]int{"u@example.com": 3}
	want := 3 * reportCreditPointsPer
	got := reportCreditReductionFor("u@example.com", counts)
	if got != want {
		t.Fatalf("expected %d, got %d", want, got)
	}
}

// TestReportCreditReductionFor_zeroWhenAbsent returns 0 so the risk
// aggregator can add unconditionally.
func TestReportCreditReductionFor_zeroWhenAbsent(t *testing.T) {
	got := reportCreditReductionFor("missing@example.com", map[string]int{"other@example.com": 3})
	if got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}
}

// TestReportCreditReductionFor_caseInsensitiveMatch keeps the look-up
// forgiving — the IMAP path might lowercase addresses while a manual
// entry preserves case.
func TestReportCreditReductionFor_caseInsensitiveMatch(t *testing.T) {
	counts := map[string]int{"u@example.com": 2}
	got := reportCreditReductionFor("U@Example.COM", counts)
	if got != 2*reportCreditPointsPer {
		t.Fatalf("expected %d, got %d", 2*reportCreditPointsPer, got)
	}
}

// --------------------------------------------------------------------
// Enhancement #5 — gamification: streak, badges, leaderboard
// --------------------------------------------------------------------

// TestBadgesFor_ladder walks the tier table: 0 credits → no badges,
// one credit → First Report only, 15 → the first three tiers, and
// 60+ → the full set in order. Order matters for the "current badge"
// UI pick (last entry).
func TestBadgesFor_ladder(t *testing.T) {
	cases := []struct {
		credits int
		want    []string
	}{
		{0, nil},
		{1, []string{ReporterBadgeFirstReport}},
		{5, []string{ReporterBadgeFirstReport, ReporterBadgeReporter}},
		{15, []string{ReporterBadgeFirstReport, ReporterBadgeReporter, ReporterBadgeVigilant}},
		{30, []string{ReporterBadgeFirstReport, ReporterBadgeReporter, ReporterBadgeVigilant, ReporterBadgeGuardian}},
		{60, []string{ReporterBadgeFirstReport, ReporterBadgeReporter, ReporterBadgeVigilant, ReporterBadgeGuardian, ReporterBadgeChampion}},
	}
	for _, c := range cases {
		got := BadgesFor(c.credits)
		if len(got) != len(c.want) {
			t.Fatalf("credits=%d: got %v, want %v", c.credits, got, c.want)
		}
		for i := range c.want {
			if got[i] != c.want[i] {
				t.Errorf("credits=%d index %d: got %q, want %q", c.credits, i, got[i], c.want[i])
			}
		}
	}
}

// TestNextBadge_reportsGap returns the next unearned tier and the
// credits still required to reach it, or empty+zero when the full
// ladder is complete. The dashboard uses this to render the progress
// nudge ("4 more to Guardian!").
func TestNextBadge_reportsGap(t *testing.T) {
	name, rem := NextBadge(0)
	if name != ReporterBadgeFirstReport || rem != 1 {
		t.Errorf("0 credits: got (%q,%d), want (%q,1)", name, rem, ReporterBadgeFirstReport)
	}
	name, rem = NextBadge(26)
	if name != ReporterBadgeGuardian || rem != 4 {
		t.Errorf("26 credits: got (%q,%d), want (%q,4)", name, rem, ReporterBadgeGuardian)
	}
	name, rem = NextBadge(999)
	if name != "" || rem != 0 {
		t.Errorf("maxed out: got (%q,%d), want empty", name, rem)
	}
}

// TestComputeReporterStreak_handlesGaps verifies the core streak
// classifier: a tight sequence yields a long streak, a gap larger
// than the window ends the count, and an empty list is zero.
func TestComputeReporterStreak_handlesGaps(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour

	// Four consecutive weeks: should count all four.
	consecutive := []time.Time{
		now.Add(-1 * day),                 // week 0
		now.Add(-8 * day),                 // week 1
		now.Add(-15 * day),                // week 2
		now.Add(-22 * day),                // week 3
		now.Add(-40 * 7 * 24 * time.Hour), // very old — must not extend
	}
	if got := computeReporterStreak(consecutive, now); got != 4 {
		t.Errorf("four consecutive weeks: got %d, want 4", got)
	}

	// A single credit in week 0 only yields streak 1.
	if got := computeReporterStreak([]time.Time{now.Add(-1 * day)}, now); got != 1 {
		t.Errorf("one recent credit: got %d, want 1", got)
	}

	// A credit in week 0 then nothing until week 3: streak is 1.
	withGap := []time.Time{
		now.Add(-1 * day),
		now.Add(-22 * day), // week 3, gap at weeks 1-2
	}
	if got := computeReporterStreak(withGap, now); got != 1 {
		t.Errorf("gap at week 1: got %d, want 1", got)
	}

	// Empty input → zero.
	if got := computeReporterStreak(nil, now); got != 0 {
		t.Errorf("empty: got %d, want 0", got)
	}
}

// TestComputeReporterStreak_skipsFutureAndZero guards the classifier
// against clock-skew and uninitialised time values — both must be
// silently dropped rather than crashing or over-counting.
func TestComputeReporterStreak_skipsFutureAndZero(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	ts := []time.Time{
		{},                       // zero-valued (legacy row)
		now.Add(24 * time.Hour),  // future (clock skew)
		now.Add(-24 * time.Hour), // one legitimate week-0 credit
	}
	if got := computeReporterStreak(ts, now); got != 1 {
		t.Errorf("mixed with bad rows: got %d, want 1", got)
	}
}

// TestReporterStreakReduction_capsAndFloor mirrors the cap/floor
// contract of the other *Reduction helpers so GetUserRiskScores can
// add them unconditionally without introducing a signed-arithmetic
// bug.
func TestReporterStreakReduction_capsAndFloor(t *testing.T) {
	cases := []struct {
		streak int
		want   int
	}{
		{0, 0},
		{1, reporterStreakPointsPerWeek},
		{reporterStreakCap/reporterStreakPointsPerWeek + 3, reporterStreakCap},
		{-4, 0},
	}
	for _, c := range cases {
		if got := reporterStreakReduction(c.streak); got != c.want {
			t.Errorf("reporterStreakReduction(%d) = %d, want %d", c.streak, got, c.want)
		}
	}
}
