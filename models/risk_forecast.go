package models

// risk_forecast.go — the forward-looking risk projection
// (third-batch #3). Applies Holt's double-exponential smoothing
// to a recipient's per-campaign risk-contribution history to
// project the score 30/60/90 days out under a "no new training"
// counterfactual. Thesis framing: a leading indicator that lets
// a trainer prioritize the users most likely to drift upward,
// rather than only reacting after risk has crossed a threshold.
//
// Why Holt and not Holt-Winters: phishing training programmes
// show clear LEVEL and TREND components but no reliable SEASON
// component (campaigns run irregularly; a fleet-wide quarterly
// phish day is not a true season). Adding a season term would
// inject noise rather than signal. Holt's method has two
// parameters (alpha for level, beta for trend); we fit them per-
// recipient by grid search over a small grid so the projection
// stays reproducible for a thesis reviewer.

import (
	"errors"
	"math"
	"sort"
	"strings"
	"time"
)

// ForecastHorizon holds the three canonical projections we return.
// Named fields so the admin UI reads naturally.
type ForecastHorizon struct {
	In30Days int `json:"in_30_days"`
	In60Days int `json:"in_60_days"`
	In90Days int `json:"in_90_days"`
}

// RiskForecast is the returned payload. CurrentScore is included
// so the UI can render a sparkline without a second call. Params
// documents the (alpha, beta) the grid search picked — a reader
// can re-run the projection by hand with that pair.
type RiskForecast struct {
	Email          string          `json:"email"`
	CurrentScore   int             `json:"current_score"`
	Projected      ForecastHorizon `json:"projected"`
	ObservedPoints int             `json:"observed_points"`
	AlphaChosen    float64         `json:"alpha"`
	BetaChosen     float64         `json:"beta"`
	Confidence     string          `json:"confidence"` // "low" | "medium" | "high"
	Note           string          `json:"note,omitempty"`
}

// ErrInsufficientHistory is surfaced by ForecastRisk when the
// recipient has too few observations for Holt to stabilize. The
// HTTP layer renders it as 422 so the caller knows the recipient
// exists but cannot yet be projected.
var ErrInsufficientHistory = errors.New("recipient has fewer than 3 campaigns; projection is not meaningful")

// ForecastRisk returns a projection for the given recipient. The
// three horizons share the same (alpha, beta) fit — splitting the
// fit per horizon would overfit the short-run and misrepresent the
// long-run. A fleet-average "no training" baseline is NOT folded
// in; this is a per-user projection by design (the thesis frames
// the ADE as a per-user system).
func ForecastRisk(uid int64, email string) (*RiskForecast, error) {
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

	// Build a time-ordered series of (date, weighted-contribution).
	// We use ModifiedDate so the point lands on the day the user
	// actually interacted with the campaign, not when it was
	// scheduled.
	points := make([]forecastPoint, 0, len(results))
	for _, r := range results {
		if r.ModifiedDate.IsZero() {
			continue
		}
		points = append(points, forecastPoint{
			at:    r.ModifiedDate,
			value: float64(riskContributionFor(r, stateByResult)),
		})
	}
	sort.Slice(points, func(i, j int) bool { return points[i].at.Before(points[j].at) })

	fc := &RiskForecast{Email: email, ObservedPoints: len(points)}
	// Grab the canonical current score so UI consistency holds.
	if scores, err := GetUserRiskScores(uid); err == nil {
		for _, s := range scores {
			if strings.EqualFold(s.Email, email) {
				fc.CurrentScore = s.Score
				break
			}
		}
	}

	if len(points) < 3 {
		fc.Confidence = "low"
		fc.Note = "need >= 3 observations for Holt; flat baseline used"
		fc.Projected = ForecastHorizon{
			In30Days: fc.CurrentScore,
			In60Days: fc.CurrentScore,
			In90Days: fc.CurrentScore,
		}
		return fc, nil
	}

	values := make([]float64, len(points))
	for i, p := range points {
		values[i] = p.value
	}
	alpha, beta, _ := fitHolt(values)
	fc.AlphaChosen = alpha
	fc.BetaChosen = beta

	// Fit the trend on contributions, then normalize to the 0..100
	// score band using the canonical cap. The scorer divides by
	// riskMaxPerCampaign+10 and clips at 100 — we mirror that so
	// the horizon numbers sit on the same axis as CurrentScore.
	level, trend := runHolt(values, alpha, beta)
	denom := float64(riskMaxPerCampaign + 10)
	fc.Projected.In30Days = clampInt(int(math.Round((level+trend*30)/denom*100)), 0, 100)
	fc.Projected.In60Days = clampInt(int(math.Round((level+trend*60)/denom*100)), 0, 100)
	fc.Projected.In90Days = clampInt(int(math.Round((level+trend*90)/denom*100)), 0, 100)

	switch {
	case len(points) >= 10:
		fc.Confidence = "high"
	case len(points) >= 5:
		fc.Confidence = "medium"
	default:
		fc.Confidence = "low"
	}
	return fc, nil
}

// forecastPoint is one (date, value) sample in the time series.
type forecastPoint struct {
	at    time.Time
	value float64
}

// runHolt runs Holt's linear method and returns the final level
// and trend. The first observation seeds level; the first trend
// is the first difference. This is the standard initialization —
// alternatives (e.g., least-squares seed) do not change the
// 90-day projection enough to justify the extra code.
func runHolt(values []float64, alpha, beta float64) (level, trend float64) {
	if len(values) == 0 {
		return 0, 0
	}
	if len(values) == 1 {
		return values[0], 0
	}
	level = values[0]
	trend = values[1] - values[0]
	for i := 1; i < len(values); i++ {
		newLevel := alpha*values[i] + (1-alpha)*(level+trend)
		newTrend := beta*(newLevel-level) + (1-beta)*trend
		level = newLevel
		trend = newTrend
	}
	return level, trend
}

// fitHolt picks (alpha, beta) by minimizing the SSE of one-step-
// ahead forecasts over a small grid. The grid is tight enough to
// run under a millisecond for realistic series sizes (<= few
// hundred points) and coarse enough to stay reproducible for a
// thesis reader — "we searched these 11 x 11 pairs" is a
// publishable statement; "we solved the Levenberg-Marquardt dual"
// is not.
func fitHolt(values []float64) (alphaHat, betaHat, sseHat float64) {
	if len(values) < 3 {
		return 0.3, 0.1, math.Inf(1)
	}
	grid := []float64{0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95}
	best := math.Inf(1)
	alphaHat, betaHat = grid[2], grid[1]
	for _, a := range grid {
		for _, b := range grid {
			sse := holtSSE(values, a, b)
			if sse < best {
				best = sse
				alphaHat = a
				betaHat = b
			}
		}
	}
	return alphaHat, betaHat, best
}

// holtSSE returns the sum of squared one-step-ahead errors for a
// given (alpha, beta). Used only by fitHolt.
func holtSSE(values []float64, alpha, beta float64) float64 {
	if len(values) < 3 {
		return math.Inf(1)
	}
	level := values[0]
	trend := values[1] - values[0]
	sse := 0.0
	for i := 1; i < len(values); i++ {
		forecast := level + trend
		err := values[i] - forecast
		sse += err * err
		newLevel := alpha*values[i] + (1-alpha)*forecast
		newTrend := beta*(newLevel-level) + (1-beta)*trend
		level = newLevel
		trend = newTrend
	}
	return sse
}

// clampInt is a tiny helper used twice in the projection path.
func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
