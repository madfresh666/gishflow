package models

// thesis_bench_test.go — micro-benchmarks for the thesis
// evaluation chapter. Numbers from these benchmarks appear in the
// paper's "performance characterization" subsection so a reader can
// assess whether the scorer / forecast / stats routines are cheap
// enough to run on every admin dashboard load.
//
// Run with:
//   go test -bench=. -benchmem -run=^$ ./models/
//
// Every benchmark is pure (no DB) so numbers are reproducible on
// any machine and comparisons across GishFlow versions stay
// meaningful.

import (
	"fmt"
	"math/rand"
	"testing"
)

// BenchmarkScoreChainRealism measures the realism scorer on a
// representative credential-phishing chain (4 steps, 2 techniques
// per step). The scorer runs on every chain the AI endpoint
// produces — latency here bounds the end-to-end /api/ai/chain
// response time.
func BenchmarkScoreChainRealism(b *testing.B) {
	chain := &AttackChain{
		Id: "bench", Version: 1, Name: "bench",
		Steps: []Step{
			{Id: "a", Kind: StepEmailSent, Mitre: []string{"T1566.002"}},
			{Id: "b", Kind: StepLinkClicked, Mitre: []string{"T1204.001"}},
			{Id: "c", Kind: StepFormSubmitted, Mitre: []string{"T1056.003"}},
			{Id: "d", Kind: StepOTPSubmitted, Mitre: []string{"T1621", "T1528"}},
		},
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ScoreChainRealism(chain)
	}
}

// BenchmarkWelchTTest measures the Welch's t-test kernel on a
// realistic sample size — ~300 click-latency observations per
// variant is what a fleet of ~1000 running one experiment
// produces. The incomplete-beta series is the hot loop.
func BenchmarkWelchTTest(b *testing.B) {
	r := rand.New(rand.NewSource(1))
	a := make([]float64, 300)
	c := make([]float64, 300)
	for i := range a {
		a[i] = r.ExpFloat64() * 120
		c[i] = r.ExpFloat64() * 180
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = welchTTest(a, c)
	}
}

// BenchmarkChiSquare2x2 measures the chi-square kernel. Runs even
// cheaper than Welch — the admin UI may call it on every row of a
// long leaderboard, so we still track it.
func BenchmarkChiSquare2x2(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_ = chiSquare2x2(120, 380, 85, 415)
	}
}

// BenchmarkRunHolt measures the Holt projection kernel on a
// 36-point series (roughly one data point per month over 3 years,
// the largest a thesis evaluation would plot).
func BenchmarkRunHolt(b *testing.B) {
	r := rand.New(rand.NewSource(2))
	series := make([]float64, 36)
	base := 20.0
	for i := range series {
		base += r.NormFloat64() * 2
		series[i] = base
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = runHolt(series, 0.3, 0.1)
	}
}

// BenchmarkFitHolt measures the 11×11 grid search. This is the
// hot path when the admin opens a per-user "forecast" drawer —
// the search runs once per recipient, so 100 recipients × this
// benchmark's time = the dashboard latency.
func BenchmarkFitHolt(b *testing.B) {
	r := rand.New(rand.NewSource(3))
	series := make([]float64, 30)
	for i := range series {
		series[i] = float64(i)*0.5 + r.NormFloat64()
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _ = fitHolt(series)
	}
}

// BenchmarkAssignVariant measures the hash-based variant
// assignment. Called once per recipient per /results read; a
// fleet of 10k recipients × one experiment makes this the
// dominant call on the A/B results endpoint.
func BenchmarkAssignVariant(b *testing.B) {
	emails := make([]string, 1000)
	for i := range emails {
		emails[i] = fmt.Sprintf("user%d@example.com", i)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = AssignVariant(42, emails[i%len(emails)])
	}
}

// BenchmarkGenerateReplayResults_1000 measures the replay harness
// at a realistic fleet size. Thesis evaluation runs replay at
// seeds × fleet sizes × rate configs; timing here tells a reader
// how long one cell of that grid takes.
func BenchmarkGenerateReplayResults_1000(b *testing.B) {
	cfg := ReplayConfig{Seed: 7, Recipients: 1000}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = GenerateReplayResults(cfg)
	}
}

// BenchmarkPolicyFirstMatchingRule measures the matcher on a
// typical 5-rule policy. Called once per /ade/recommend, so this
// is the ADE path's steady-state cost.
func BenchmarkPolicyFirstMatchingRule(b *testing.B) {
	policy := &Policy{
		Version: 1,
		Rules: []PolicyRule{
			{Name: "fresh", Match: PolicyMatch{CampaignsMax: intPtr(0)}, Select: PolicySelect{Difficulty: DifficultyEasy}},
			{Name: "struggling", Match: PolicyMatch{Tier: "High", QuizAccuracyMax: f64Ptr(0.5)}, Select: PolicySelect{Difficulty: DifficultyEasy}},
			{Name: "high", Match: PolicyMatch{Tier: "High"}, Select: PolicySelect{Difficulty: DifficultyHard}},
			{Name: "low-coverage", Match: PolicyMatch{MitreCoverageMax: intPtr(1)}, Select: PolicySelect{Difficulty: DifficultyMedium, MitreNovelOnly: true}},
			{Name: "default", Match: PolicyMatch{}, Select: PolicySelect{Difficulty: DifficultyMedium}},
		},
	}
	profile := UserProfile{Tier: "Medium", Campaigns: 8, QuizAnswered: 10, QuizAccuracy: 0.7}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = policy.FirstMatchingRule(profile)
	}
}
