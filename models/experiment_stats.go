package models

// experiment_stats.go — the two statistical tests the A/B
// framework surfaces on each experiment's results endpoint.
//
// Why two tests: clicked-vs-not is a proportion (categorical, 2x2)
// and the canonical test is a chi-square or two-proportion z-test;
// click-latency is continuous (seconds from send to click) and the
// canonical comparison of two independent means with possibly
// unequal variances is Welch's t-test. Reporting both lets a
// thesis reader cross-check the headline finding — "variant B
// clicks less often and when it does click it takes longer" is a
// much stronger claim than either half alone.
//
// Implementations: both tests are implemented from first
// principles so this package has no runtime dependency on
// gonum/stat or similar. P-values for the t-distribution are
// computed via a direct series expansion of the incomplete beta
// function — accurate enough for the sample sizes a phishing
// campaign produces (hundreds, not millions).

import (
	"fmt"
	"math"
	"time"
)

// VariantCounts captures the raw per-variant tally feeding both
// tests. Clicks is "the recipient reached EventClicked or
// EventDataSubmit" (so a submit implies a click). ClickLatencies
// are per-recipient latencies in seconds, only for recipients who
// did click.
type VariantCounts struct {
	Variant        string    `json:"variant"`
	N              int       `json:"n"`
	Clicks         int       `json:"clicks"`
	Submits        int       `json:"submits"`
	Reports        int       `json:"reports"`
	ClickLatencies []float64 `json:"click_latencies_seconds"`
	ClickRate      float64   `json:"click_rate"`
	SubmitRate     float64   `json:"submit_rate"`
	ReportRate     float64   `json:"report_rate"`
	MeanLatencyS   float64   `json:"mean_click_latency_seconds,omitempty"`
	StdDevLatencyS float64   `json:"stddev_click_latency_seconds,omitempty"`
}

// StatTestResult is the renderable output of one test. Statistic
// is the test statistic (chi-square's X^2 or Welch's t); DF is the
// degrees of freedom; PValue is two-sided for the t-test and from
// the upper tail of the chi-square distribution for the proportion
// test.
type StatTestResult struct {
	Test        string  `json:"test"`
	Statistic   float64 `json:"statistic"`
	DF          float64 `json:"df"`
	PValue      float64 `json:"p_value"`
	Significant bool    `json:"significant"` // p < 0.05 shorthand for the admin UI
	Note        string  `json:"note,omitempty"`
}

// ExperimentResults is the full payload the results handler
// returns — the per-variant counts and both tests.
type ExperimentResults struct {
	ExperimentId    int64          `json:"experiment_id"`
	VariantA        VariantCounts  `json:"variant_a"`
	VariantB        VariantCounts  `json:"variant_b"`
	ChiSquareClicks StatTestResult `json:"chi_square_clicks"`
	WelchLatency    StatTestResult `json:"welch_latency"`
}

// ComputeExperimentResults loads every result tied to the operator
// and partitions it by the AssignVariant hash on the recipient
// email. Chains are matched against VariantAChainId /
// VariantBChainId through the paired ChainState so only results
// from campaigns actually running one of the two variants are
// counted.
func ComputeExperimentResults(exp *Experiment) (*ExperimentResults, error) {
	results := []Result{}
	if err := db.Where("user_id=?", exp.UserId).Find(&results).Error; err != nil {
		return nil, err
	}
	stateByResult := loadChainStatesForResults(results)

	out := &ExperimentResults{
		ExperimentId: exp.Id,
		VariantA:     VariantCounts{Variant: ExperimentVariantA},
		VariantB:     VariantCounts{Variant: ExperimentVariantB},
	}
	for _, r := range results {
		cs, ok := stateByResult[r.Id]
		if !ok {
			continue
		}
		var side *VariantCounts
		switch cs.ChainId {
		case exp.VariantAChainId:
			// Chain-id match alone is not enough — a recipient could
			// end up on the same chain via the normal campaign flow.
			// Gate by the AssignVariant hash so only recipients the
			// framework WOULD HAVE assigned to this variant count.
			if AssignVariant(exp.Id, r.Email) == ExperimentVariantA {
				side = &out.VariantA
			}
		case exp.VariantBChainId:
			if AssignVariant(exp.Id, r.Email) == ExperimentVariantB {
				side = &out.VariantB
			}
		}
		if side == nil {
			continue
		}
		side.N++
		clicked := r.Status == EventClicked || r.Status == EventDataSubmit
		if clicked {
			side.Clicks++
			latency := r.ModifiedDate.Sub(r.SendDate).Seconds()
			if latency > 0 && !r.SendDate.IsZero() && !r.ModifiedDate.IsZero() {
				side.ClickLatencies = append(side.ClickLatencies, latency)
			}
		}
		if r.Status == EventDataSubmit {
			side.Submits++
		}
		if r.Reported {
			side.Reports++
		}
	}
	finalizeVariant(&out.VariantA)
	finalizeVariant(&out.VariantB)
	out.ChiSquareClicks = chiSquare2x2(
		out.VariantA.Clicks, out.VariantA.N-out.VariantA.Clicks,
		out.VariantB.Clicks, out.VariantB.N-out.VariantB.Clicks,
	)
	out.WelchLatency = welchTTest(out.VariantA.ClickLatencies, out.VariantB.ClickLatencies)
	return out, nil
}

// finalizeVariant computes the rate fields and latency stats from
// the raw counts. Called after the partition loop so the caller
// does not have to remember.
func finalizeVariant(v *VariantCounts) {
	if v.N > 0 {
		v.ClickRate = float64(v.Clicks) / float64(v.N)
		v.SubmitRate = float64(v.Submits) / float64(v.N)
		v.ReportRate = float64(v.Reports) / float64(v.N)
	}
	if len(v.ClickLatencies) > 0 {
		mean, sd := meanStd(v.ClickLatencies)
		v.MeanLatencyS = mean
		v.StdDevLatencyS = sd
	}
}

// chiSquare2x2 runs a chi-square test on a 2x2 contingency table
// (success/failure × variantA/variantB). Uses the uncorrected
// formula — we are not doing Yates's correction because the sample
// sizes in a serious phishing-simulation campaign are large
// enough that the continuity correction is over-conservative.
// Returns df=1 always for a 2x2.
func chiSquare2x2(aSucc, aFail, bSucc, bFail int) StatTestResult {
	result := StatTestResult{Test: "chi_square"}
	totals := aSucc + aFail + bSucc + bFail
	if totals == 0 {
		result.Note = "no observations"
		return result
	}
	rowA := float64(aSucc + aFail)
	rowB := float64(bSucc + bFail)
	colSucc := float64(aSucc + bSucc)
	colFail := float64(aFail + bFail)
	n := float64(totals)

	// Expected cell counts under H0 (independence).
	eASucc := rowA * colSucc / n
	eAFail := rowA * colFail / n
	eBSucc := rowB * colSucc / n
	eBFail := rowB * colFail / n

	// If any expected count is zero, the chi-square is undefined.
	// We surface a note and leave the statistic at NaN-friendly 0.
	if eASucc == 0 || eAFail == 0 || eBSucc == 0 || eBFail == 0 {
		result.Note = "expected count zero — test undefined"
		return result
	}

	chi := sq(float64(aSucc)-eASucc)/eASucc +
		sq(float64(aFail)-eAFail)/eAFail +
		sq(float64(bSucc)-eBSucc)/eBSucc +
		sq(float64(bFail)-eBFail)/eBFail

	result.Statistic = chi
	result.DF = 1
	result.PValue = chiSquarePValue(chi, 1)
	result.Significant = result.PValue < 0.05
	return result
}

// welchTTest runs Welch's two-sample t-test on two slices of
// continuous observations. Returns the t statistic, Welch-
// Satterthwaite df, and a two-sided p-value. Returns df=0 and a
// note when either sample has fewer than two observations (the
// test is not defined there).
func welchTTest(a, b []float64) StatTestResult {
	result := StatTestResult{Test: "welch_t"}
	if len(a) < 2 || len(b) < 2 {
		result.Note = "insufficient observations (need >=2 per sample)"
		return result
	}
	meanA, sdA := meanStd(a)
	meanB, sdB := meanStd(b)
	varA := sdA * sdA
	varB := sdB * sdB
	nA := float64(len(a))
	nB := float64(len(b))
	seSq := varA/nA + varB/nB
	if seSq == 0 {
		result.Note = "zero within-group variance — t statistic undefined"
		return result
	}
	t := (meanA - meanB) / math.Sqrt(seSq)
	// Welch-Satterthwaite degrees of freedom.
	numer := sq(seSq)
	denom := sq(varA/nA)/(nA-1) + sq(varB/nB)/(nB-1)
	df := numer / denom
	result.Statistic = t
	result.DF = df
	result.PValue = twoSidedTPValue(t, df)
	result.Significant = result.PValue < 0.05
	return result
}

// meanStd returns the sample mean and (Bessel-corrected) sample
// standard deviation of the slice. The caller has already checked
// len >= 2 before using the SD.
func meanStd(xs []float64) (float64, float64) {
	if len(xs) == 0 {
		return 0, 0
	}
	sum := 0.0
	for _, x := range xs {
		sum += x
	}
	mean := sum / float64(len(xs))
	if len(xs) < 2 {
		return mean, 0
	}
	ss := 0.0
	for _, x := range xs {
		ss += sq(x - mean)
	}
	return mean, math.Sqrt(ss / float64(len(xs)-1))
}

// twoSidedTPValue evaluates P(|T| > |t|) for Student-t with df.
// Uses the identity P(|T| > |t|) = I_{df/(df+t^2)}(df/2, 1/2)
// where I is the regularized incomplete beta function. The series
// is accurate to ~1e-10 for the df and t values our campaigns
// produce.
func twoSidedTPValue(t, df float64) float64 {
	if df <= 0 || math.IsNaN(t) || math.IsNaN(df) {
		return math.NaN()
	}
	x := df / (df + t*t)
	return regIncompleteBeta(x, df/2, 0.5)
}

// chiSquarePValue evaluates P(X^2 > x) for df degrees of freedom
// via the regularized upper incomplete gamma Q(df/2, x/2).
func chiSquarePValue(x, df float64) float64 {
	if x <= 0 {
		return 1
	}
	if df <= 0 {
		return math.NaN()
	}
	return regUpperIncompleteGamma(df/2, x/2)
}

// sq squares a float. Trivially small helper, named so the chi-
// square formula above reads cleanly.
func sq(x float64) float64 { return x * x }

// regIncompleteBeta returns the regularized incomplete beta
// function I_x(a, b). Implementation is Numerical Recipes'
// continued-fraction evaluation — accurate to ~1e-15 for the
// argument ranges we hit here. The symmetry I_x(a,b) =
// 1 - I_{1-x}(b,a) speeds convergence when x is far from a/(a+b).
func regIncompleteBeta(x, a, b float64) float64 {
	if x < 0 || x > 1 {
		return math.NaN()
	}
	if x == 0 || x == 1 {
		return x
	}
	// logBeta is the natural log of the complete beta function.
	logBeta := logGamma(a) + logGamma(b) - logGamma(a+b)
	front := math.Exp(a*math.Log(x) + b*math.Log(1-x) - logBeta)
	if x < (a+1)/(a+b+2) {
		return front * betaCF(x, a, b) / a
	}
	return 1 - front*betaCF(1-x, b, a)/b
}

// betaCF is the continued-fraction half of the incomplete beta
// evaluation. Standard Lentz-with-modification algorithm.
func betaCF(x, a, b float64) float64 {
	const maxIter = 200
	const eps = 1e-15
	qab := a + b
	qap := a + 1
	qam := a - 1
	c := 1.0
	d := 1 - qab*x/qap
	if math.Abs(d) < 1e-30 {
		d = 1e-30
	}
	d = 1 / d
	h := d
	for m := 1; m <= maxIter; m++ {
		mf := float64(m)
		m2 := 2 * mf
		aa := mf * (b - mf) * x / ((qam + m2) * (a + m2))
		d = 1 + aa*d
		if math.Abs(d) < 1e-30 {
			d = 1e-30
		}
		c = 1 + aa/c
		if math.Abs(c) < 1e-30 {
			c = 1e-30
		}
		d = 1 / d
		h *= d * c
		aa = -(a + mf) * (qab + mf) * x / ((a + m2) * (qap + m2))
		d = 1 + aa*d
		if math.Abs(d) < 1e-30 {
			d = 1e-30
		}
		c = 1 + aa/c
		if math.Abs(c) < 1e-30 {
			c = 1e-30
		}
		d = 1 / d
		del := d * c
		h *= del
		if math.Abs(del-1) < eps {
			return h
		}
	}
	return h
}

// logGamma returns ln|Γ(x)|. Wrapper so the beta/gamma helpers
// read cleanly.
func logGamma(x float64) float64 { return math.Log(math.Abs(mustGamma(x))) }

// mustGamma is a thin wrapper over math.Gamma that keeps the
// argument well-conditioned for the range we care about. The
// regularized incomplete beta/gamma routines never hand mustGamma
// a negative integer.
func mustGamma(x float64) float64 { return math.Gamma(x) }

// regUpperIncompleteGamma returns Q(a, x) = Γ(a,x) / Γ(a). For
// small x (<a+1), continued fractions are slow and the series
// expansion converges fast; for large x it's the opposite, so we
// pick the branch by value. Implementation follows Numerical
// Recipes Section 6.2.
func regUpperIncompleteGamma(a, x float64) float64 {
	if x < 0 || a <= 0 {
		return math.NaN()
	}
	if x == 0 {
		return 1
	}
	if x < a+1 {
		return 1 - gammaSeries(a, x)
	}
	return gammaCF(a, x)
}

func gammaSeries(a, x float64) float64 {
	const maxIter = 300
	const eps = 1e-15
	ap := a
	sum := 1 / a
	del := sum
	for i := 0; i < maxIter; i++ {
		ap++
		del *= x / ap
		sum += del
		if math.Abs(del) < math.Abs(sum)*eps {
			break
		}
	}
	return sum * math.Exp(-x+a*math.Log(x)-logGamma(a))
}

func gammaCF(a, x float64) float64 {
	const maxIter = 300
	const eps = 1e-15
	b := x + 1 - a
	c := 1 / 1e-30
	d := 1 / b
	h := d
	for i := 1; i <= maxIter; i++ {
		an := -float64(i) * (float64(i) - a)
		b += 2
		d = an*d + b
		if math.Abs(d) < 1e-30 {
			d = 1e-30
		}
		c = b + an/c
		if math.Abs(c) < 1e-30 {
			c = 1e-30
		}
		d = 1 / d
		del := d * c
		h *= del
		if math.Abs(del-1) < eps {
			break
		}
	}
	return h * math.Exp(-x+a*math.Log(x)-logGamma(a))
}

// formatLatency is a readability helper for human-facing strings
// (e.g., experiment summaries) — unused by the test routines but
// kept here because the Results handler exposes variant counts
// and the admin UI may want a formatted mean. Returns "n/a" for
// a zero mean.
func formatLatency(seconds float64) string {
	if seconds <= 0 {
		return "n/a"
	}
	if seconds < 60 {
		return fmt.Sprintf("%.1fs", seconds)
	}
	return (time.Duration(seconds) * time.Second).Truncate(time.Second).String()
}

// _ consumes formatLatency to keep the compiler happy if the
// admin UI has not yet called into it. Harmless — the symbol is
// exported in intent but unused in this package.
var _ = formatLatency
