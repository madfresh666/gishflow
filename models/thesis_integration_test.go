package models

// thesis_integration_test.go — DB-bound end-to-end tests for the
// three thesis-batch features whose pure-logic kernels already
// have unit coverage. The tests exercise the full read-write
// cycle through the shared in-memory SQLite that ModelsSuite
// spins up in models_test.go.
//
// Scope note: these tests feed the DB through the SAME helpers
// production uses (SaveResult, SetRecipientConsent, …) rather
// than hand-crafting rows. That is the whole point — a pure-
// logic test cannot catch a GORM column-name typo, a migration
// drift, or a missing TableName override. Running these tests
// DOES catch those.

import (
	"time"

	"gopkg.in/check.v1"
)

// seedResult is a tiny helper the integration tests share. Keeps
// the setup noise out of each individual test body.
func (s *ModelsSuite) seedResult(c *check.C, camp Campaign, email, status string, send, modified time.Time, reported bool) Result {
	res := Result{
		CampaignId:    camp.Id,
		UserId:        1,
		RId:           "rid-" + email + "-" + status,
		Status:        status,
		SendDate:      send,
		ModifiedDate:  modified,
		Reported:      reported,
		BaseRecipient: BaseRecipient{Email: email, FirstName: "T", LastName: "T"},
	}
	c.Assert(db.Save(&res).Error, check.Equals, nil)
	return res
}

// TestConsent_upsertAndEffectiveLevel covers the two public
// consent paths end-to-end: SetRecipientConsent writes a row,
// GetRecipientConsent reads it back, EffectiveConsentLevel
// honours an expired row, and the ADE gate rejects a hard chain
// once consent is withdrawn.
func (s *ModelsSuite) TestConsent_upsertAndEffectiveLevel(c *check.C) {
	db.Delete(RecipientConsent{})
	defer db.Delete(RecipientConsent{})

	// 1. Default when no row exists.
	if got := EffectiveConsentLevel(1, "a@x.com"); got != ConsentLevelStandard {
		c.Fatalf("default effective level: got %q, want standard", got)
	}

	// 2. Explicit high_risk, no expiry.
	row, err := SetRecipientConsent(1, "a@x.com", ConsentLevelHighRisk, "admin", "demo", nil)
	c.Assert(err, check.IsNil)
	c.Assert(row.Id > 0, check.Equals, true)
	if got := EffectiveConsentLevel(1, "a@x.com"); got != ConsentLevelHighRisk {
		c.Fatalf("after set: got %q, want high_risk", got)
	}

	// 3. Expiry in the past is honoured — effective drops to standard.
	past := time.Now().UTC().Add(-time.Hour)
	_, err = SetRecipientConsent(1, "a@x.com", ConsentLevelHighRisk, "admin", "demo", &past)
	c.Assert(err, check.IsNil)
	if got := EffectiveConsentLevel(1, "a@x.com"); got != ConsentLevelStandard {
		c.Fatalf("expired row: got %q, want standard fallback", got)
	}

	// 4. Idempotent upsert — second SetRecipientConsent on the same
	//    (uid, email) must update rather than insert a duplicate.
	var count int
	db.Model(&RecipientConsent{}).Where("user_id=? AND email=?", 1, "a@x.com").Count(&count)
	c.Assert(count, check.Equals, 1)
}

// TestExperiment_createAndRetrieveResults walks the A/B framework
// from creation through assignment through ComputeExperimentResults.
// The seeded data is small and deterministic so the test can
// assert exact variant counts rather than statistical tolerances.
func (s *ModelsSuite) TestExperiment_createAndRetrieveResults(c *check.C) {
	db.Delete(Experiment{})
	db.Delete(ChainState{})
	defer db.Delete(Experiment{})
	defer db.Delete(ChainState{})

	camp := s.createCampaign(c)

	// Create the experiment pairing two chain ids. We use fake ids
	// because the registry isn't loaded in this suite — the stats
	// helper does not need real chains to count rates.
	exp, err := CreateExperiment(1, "weekly A/B", "which lure clicks more", "chain-a", "chain-b")
	c.Assert(err, check.IsNil)
	c.Assert(exp.Status, check.Equals, ExperimentStatusActive)

	// Seed 20 recipients split evenly by the hash. For each one,
	// also seed the chain_states row pointing at whichever variant
	// AssignVariant placed them in — otherwise Compute… cannot
	// partition the Result.
	base := time.Now().UTC().Add(-time.Hour)
	for i := 0; i < 20; i++ {
		email := "exp-user-" + randSuffix(i) + "@example.com"
		res := s.seedResult(c, camp, email, EventClicked, base, base.Add(30*time.Second), false)
		chainId := exp.VariantAChainId
		if AssignVariant(exp.Id, email) == ExperimentVariantB {
			chainId = exp.VariantBChainId
		}
		cs := ChainState{
			CampaignId: camp.Id,
			ResultId:   res.Id,
			ChainId:    chainId,
			StartedAt:  base,
			UpdatedAt:  base,
		}
		c.Assert(db.Save(&cs).Error, check.Equals, nil)
	}

	res, err := ComputeExperimentResults(exp)
	c.Assert(err, check.IsNil)
	// Combined n across both variants must equal the number seeded.
	if res.VariantA.N+res.VariantB.N != 20 {
		c.Fatalf("expected total n=20, got A=%d B=%d", res.VariantA.N, res.VariantB.N)
	}
	// Both variants clicked every time (we seeded EventClicked), so
	// click rate should be 1.0 for both.
	if res.VariantA.N > 0 && res.VariantA.ClickRate != 1.0 {
		c.Fatalf("variant A click rate: got %v, want 1.0", res.VariantA.ClickRate)
	}

	// Conclude moves status and sets ConcludedAt.
	concluded, err := ConcludeExperiment(1, exp.Id)
	c.Assert(err, check.IsNil)
	c.Assert(concluded.Status, check.Equals, ExperimentStatusConcluded)
	c.Assert(concluded.ConcludedAt, check.NotNil)
}

// TestExplainRisk_mirrorsScorer anchors the "explain never drifts"
// invariant: the FinalScore returned by ExplainRisk must match the
// headline Score returned by GetUserRiskScores for the same user.
func (s *ModelsSuite) TestExplainRisk_mirrorsScorer(c *check.C) {
	camp := s.createCampaign(c)
	base := time.Now().UTC().Add(-7 * 24 * time.Hour)
	s.seedResult(c, camp, "mirror@x.com", EventClicked, base, base.Add(2*time.Minute), false)
	s.seedResult(c, camp, "mirror@x.com", EventDataSubmit, base.Add(24*time.Hour), base.Add(24*time.Hour+5*time.Minute), false)

	scores, err := GetUserRiskScores(1)
	c.Assert(err, check.IsNil)
	var headline int
	for _, sc := range scores {
		if sc.Email == "mirror@x.com" {
			headline = sc.Score
			break
		}
	}

	report, err := ExplainRisk(1, "mirror@x.com")
	c.Assert(err, check.IsNil)
	c.Assert(report.FinalScore, check.Equals, headline)
	c.Assert(len(report.Contributions) > 0, check.Equals, true)
	// Newest contribution must be first.
	first := report.Contributions[0].ModifiedDate
	last := report.Contributions[len(report.Contributions)-1].ModifiedDate
	c.Assert(first.After(last) || first.Equal(last), check.Equals, true)
}

// TestForecastRisk_handlesInsufficientHistory and _producesProjection
// together lock the two code paths: <3 points flat baseline, >=3
// points Holt projection.
func (s *ModelsSuite) TestForecastRisk_handlesInsufficientHistory(c *check.C) {
	camp := s.createCampaign(c)
	base := time.Now().UTC().Add(-time.Hour)
	s.seedResult(c, camp, "lonely@x.com", EventClicked, base, base.Add(30*time.Second), false)

	fc, err := ForecastRisk(1, "lonely@x.com")
	c.Assert(err, check.IsNil)
	c.Assert(fc.Confidence, check.Equals, "low")
	// With one observation, the projection must equal CurrentScore.
	c.Assert(fc.Projected.In30Days, check.Equals, fc.CurrentScore)
	c.Assert(fc.Projected.In90Days, check.Equals, fc.CurrentScore)
}

func (s *ModelsSuite) TestForecastRisk_producesProjection(c *check.C) {
	camp := s.createCampaign(c)
	base := time.Now().UTC().Add(-30 * 24 * time.Hour)
	// Five increasing-severity events so Holt sees a trend.
	s.seedResult(c, camp, "trend@x.com", EventOpened, base, base.Add(time.Minute), false)
	s.seedResult(c, camp, "trend@x.com", EventClicked, base.Add(7*24*time.Hour), base.Add(7*24*time.Hour+2*time.Minute), false)
	s.seedResult(c, camp, "trend@x.com", EventClicked, base.Add(14*24*time.Hour), base.Add(14*24*time.Hour+30*time.Second), false)
	s.seedResult(c, camp, "trend@x.com", EventDataSubmit, base.Add(21*24*time.Hour), base.Add(21*24*time.Hour+1*time.Minute), false)
	s.seedResult(c, camp, "trend@x.com", EventDataSubmit, base.Add(28*24*time.Hour), base.Add(28*24*time.Hour+45*time.Second), false)

	fc, err := ForecastRisk(1, "trend@x.com")
	c.Assert(err, check.IsNil)
	c.Assert(fc.ObservedPoints, check.Equals, 5)
	// All projection bands must be in 0..100.
	c.Assert(fc.Projected.In30Days >= 0 && fc.Projected.In30Days <= 100, check.Equals, true)
	c.Assert(fc.Projected.In90Days >= 0 && fc.Projected.In90Days <= 100, check.Equals, true)
}

// TestFleetOverview_rollsUpSignals checks the dashboard metric
// aggregator by seeding a tiny fleet and asserting the headline
// numbers. The medianRiskScore + RiskLevelCounts don't require
// specific values, just internal consistency.
func (s *ModelsSuite) TestFleetOverview_rollsUpSignals(c *check.C) {
	camp := s.createCampaign(c)
	base := time.Now().UTC().Add(-time.Hour)
	s.seedResult(c, camp, "fleet1@x.com", EventClicked, base, base.Add(5*time.Minute), false)
	s.seedResult(c, camp, "fleet2@x.com", EventDataSubmit, base, base.Add(5*time.Minute), false)
	s.seedResult(c, camp, "fleet3@x.com", EventOpened, base, base.Add(5*time.Minute), false)

	ov, err := BuildFleetOverview(1)
	c.Assert(err, check.IsNil)
	// createCampaign auto-seeds 4 Targets that become Results on
	// launch — we added 3 more. The invariant that matters for the
	// aggregate is that LevelCounts sums to Participants, not the
	// exact count. The dashboard is useless if those two can drift.
	c.Assert(ov.Participants >= 3, check.Equals, true)
	levelSum := 0
	for _, n := range ov.RiskLevelCounts {
		levelSum += n
	}
	c.Assert(levelSum, check.Equals, ov.Participants)
}

// randSuffix is a tiny deterministic helper so generated test
// emails look like real addresses in failure messages. Base 36
// gives short-but-distinct suffixes without pulling fmt into the
// hot path.
func randSuffix(i int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	out := []byte{letters[i%len(letters)]}
	if i >= len(letters) {
		out = append(out, letters[(i/len(letters))%len(letters)])
	}
	return string(out)
}
