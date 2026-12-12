package models

import (
	"testing"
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
