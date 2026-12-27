package models

// replay.go — synthetic-data harness for the thesis evaluation
// section (third-batch #5). Generates controlled fleet histories
// so a reader can reproduce the A/B framework's significance
// numbers, the risk-forecast projections, and the ADE rule-fire
// rate under known distributions.
//
// What it does NOT do: this harness builds in-memory slices of
// synthetic Results; it does not write them to the DB. That
// keeps the replay path safe to run against a production DB
// (the thesis defender can demo it on their laptop without
// contaminating real data). Call-sites that want DB-backed
// synthesis can wrap these helpers themselves.
//
// Reproducibility: every generator takes an explicit *rand.Rand
// (seeded by the caller) so a reader can replay the exact same
// fleet with the seed printed in the paper.

import (
	"errors"
	"fmt"
	"math/rand"
	"time"
)

// ReplayConfig captures the knobs a thesis reader can turn to
// reproduce a published evaluation. Every field has a default
// documented alongside its name.
type ReplayConfig struct {
	Seed         int64     `json:"seed"`           // fixed seed for reproducibility
	UserId       int64     `json:"user_id"`        // operator id to attach every synthetic result to
	CampaignId   int64     `json:"campaign_id"`    // synthetic campaign id (NOT persisted)
	Recipients   int       `json:"recipients"`     // fleet size
	ClickRate    float64   `json:"click_rate"`     // P(status=clicked | open)
	SubmitRate   float64   `json:"submit_rate"`    // P(status=submit | click)
	ReportRate   float64   `json:"report_rate"`    // P(reported=true | open)
	TrainRate    float64   `json:"train_rate"`     // P(trained=true | reached training)
	StartAt      time.Time `json:"start_at"`       // first SendDate; sampled uniformly over 24h after this
	MeanLatencyS float64   `json:"mean_latency_s"` // mean click latency in seconds (exponential)
}

// Defaults applied by (*ReplayConfig).Normalize() when a field is
// left zero — tuned against a baseline credential-phishing campaign
// so the "no overrides" case still produces something realistic.
const (
	defaultReplayRecipients  = 100
	defaultReplayClickRate   = 0.25
	defaultReplaySubmitRate  = 0.4
	defaultReplayReportRate  = 0.1
	defaultReplayTrainRate   = 0.7
	defaultReplayLatencySecs = 180.0
)

// Normalize fills in defaults for any unset field. Follows the
// idiomatic Go pattern "zero value == unset": a caller who
// genuinely wants a 0% click rate must set the value to a tiny
// positive number (1e-9), which is indistinguishable from zero
// in a 5000-row simulation but keeps the ergonomics of leaving
// fields blank.
func (c *ReplayConfig) Normalize() {
	if c.Recipients <= 0 {
		c.Recipients = defaultReplayRecipients
	}
	if c.ClickRate <= 0 || c.ClickRate > 1 {
		c.ClickRate = defaultReplayClickRate
	}
	if c.SubmitRate <= 0 || c.SubmitRate > 1 {
		c.SubmitRate = defaultReplaySubmitRate
	}
	if c.ReportRate <= 0 || c.ReportRate > 1 {
		c.ReportRate = defaultReplayReportRate
	}
	if c.TrainRate <= 0 || c.TrainRate > 1 {
		c.TrainRate = defaultReplayTrainRate
	}
	if c.MeanLatencyS <= 0 {
		c.MeanLatencyS = defaultReplayLatencySecs
	}
	if c.StartAt.IsZero() {
		c.StartAt = time.Now().UTC().Add(-24 * time.Hour)
	}
}

// GenerateReplayResults synthesizes a slice of Result rows from
// the config. Every result gets a deterministic email of the
// form "replay-<i>@gishflow.local" so the caller can locate
// them if they do choose to persist. Status/Reported/Trained
// are sampled from the config's rates; ModifiedDate = SendDate
// plus an exponential latency so the click-latency statistics
// used by Welch's t-test look realistic.
func GenerateReplayResults(c ReplayConfig) ([]Result, error) {
	c.Normalize()
	if c.Recipients > 100000 {
		return nil, errors.New("replay: refusing to synthesize more than 100000 recipients")
	}
	r := rand.New(rand.NewSource(c.Seed))
	out := make([]Result, 0, c.Recipients)
	for i := 0; i < c.Recipients; i++ {
		email := fmt.Sprintf("replay-%d@gishflow.local", i)
		send := c.StartAt.Add(time.Duration(r.Float64() * 24 * float64(time.Hour)))
		status := EventOpened
		// Open is the baseline; click gates on ClickRate.
		if r.Float64() < c.ClickRate {
			status = EventClicked
			if r.Float64() < c.SubmitRate {
				status = EventDataSubmit
			}
		}
		latency := r.ExpFloat64() * c.MeanLatencyS
		res := Result{
			UserId:     c.UserId,
			CampaignId: c.CampaignId,
			BaseRecipient: BaseRecipient{
				Email:     email,
				FirstName: fmt.Sprintf("Replay%d", i),
			},
			Status:       status,
			SendDate:     send,
			ModifiedDate: send.Add(time.Duration(latency * float64(time.Second))),
			Reported:     r.Float64() < c.ReportRate,
			Trained:      r.Float64() < c.TrainRate,
		}
		out = append(out, res)
	}
	return out, nil
}

// SummarizeReplay returns the empirical rates of a generated fleet.
// Used by the replay tests to confirm the sampler hit its targets
// within a tolerance — also useful to a thesis reader eye-balling
// the seed.
type ReplaySummary struct {
	Recipients     int     `json:"recipients"`
	ClickRateObs   float64 `json:"click_rate_observed"`
	SubmitRateObs  float64 `json:"submit_rate_observed"`
	ReportRateObs  float64 `json:"report_rate_observed"`
	TrainRateObs   float64 `json:"train_rate_observed"`
	MeanLatencyObs float64 `json:"mean_latency_seconds_observed"`
}

// SummarizeReplay computes the observed rates from a generated
// slice. Separate from the generator so a caller can replay a
// stored slice loaded from disk.
func SummarizeReplay(results []Result) ReplaySummary {
	s := ReplaySummary{Recipients: len(results)}
	if len(results) == 0 {
		return s
	}
	clicks, submits, reports, trained := 0, 0, 0, 0
	totalLatency := 0.0
	clickCount := 0
	for _, r := range results {
		switch r.Status {
		case EventClicked:
			clicks++
		case EventDataSubmit:
			clicks++
			submits++
		}
		if r.Reported {
			reports++
		}
		if r.Trained {
			trained++
		}
		if !r.SendDate.IsZero() && !r.ModifiedDate.IsZero() {
			totalLatency += r.ModifiedDate.Sub(r.SendDate).Seconds()
			clickCount++
		}
	}
	n := float64(len(results))
	s.ClickRateObs = float64(clicks) / n
	// Submit rate is submits given clicks — mirror the generator's
	// conditional sampling so the summary and the config are on the
	// same axis.
	if clicks > 0 {
		s.SubmitRateObs = float64(submits) / float64(clicks)
	}
	s.ReportRateObs = float64(reports) / n
	s.TrainRateObs = float64(trained) / n
	if clickCount > 0 {
		s.MeanLatencyObs = totalLatency / float64(clickCount)
	}
	return s
}
