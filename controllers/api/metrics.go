package api

// metrics.go — a small Prometheus text-exposition endpoint built
// without a dependency on the official client. Why hand-rolled:
// the metrics surface is tiny (counters + gauges derived from DB
// aggregates), and adding github.com/prometheus/client_golang
// would roughly double the dependency tree for a thesis prototype.
// Thesis framing: "observable platform, no new runtime deps."
//
// Format reference:
//   https://prometheus.io/docs/instrumenting/exposition_formats/
//
// Values are refreshed on every scrape — no in-memory caching —
// so a Prometheus scrape interval of 1 min means at most one
// aggregation pass per minute. For a thesis demo fleet that
// stays well under a millisecond.

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	ctx "github.com/gophish/gophish/context"
	"github.com/gophish/gophish/models"
)

// Metrics handles GET /api/metrics. Returns Prometheus text format.
// Contains ONLY aggregate counts — never PII — so scraping the
// endpoint is safe to pipe into a shared dashboard.
func (as *Server) Metrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	uid := ctx.Get(r, "user_id").(int64)
	overview, _ := models.BuildFleetOverview(uid)

	var b strings.Builder
	fmt.Fprintln(&b, "# HELP gishflow_build_info Build info")
	fmt.Fprintln(&b, "# TYPE gishflow_build_info gauge")
	fmt.Fprintln(&b, `gishflow_build_info{version="thesis"} 1`)

	if overview != nil {
		writeGauge(&b, "gishflow_participants_total",
			"Distinct recipients across this operator's campaigns",
			overview.Participants)
		writeGauge(&b, "gishflow_median_risk_score",
			"Median risk score across this operator's fleet (0-100)",
			overview.MedianRiskScore)
		writeGauge(&b, "gishflow_mitre_coverage_techniques",
			"Distinct MITRE ATT&CK techniques exercised across the fleet",
			overview.MitreCoverage)
		writeGauge(&b, "gishflow_report_credits_total",
			"Cumulative report-phish credits across the fleet",
			overview.TotalReportCredits)
		writeGauge(&b, "gishflow_reporters_streaked",
			"Reporters with an active >=1-week reporting streak",
			overview.ReportersWithStreaks)
		// Per-level labelled gauges.
		fmt.Fprintln(&b, "# HELP gishflow_fleet_level Users per risk-level bucket")
		fmt.Fprintln(&b, "# TYPE gishflow_fleet_level gauge")
		for level, count := range overview.RiskLevelCounts {
			fmt.Fprintf(&b, "gishflow_fleet_level{level=%q} %d\n", level, count)
		}
		// Per-badge gauges.
		fmt.Fprintln(&b, "# HELP gishflow_badge_holders Users holding a given badge")
		fmt.Fprintln(&b, "# TYPE gishflow_badge_holders gauge")
		for badge, count := range overview.BadgeCounts {
			fmt.Fprintf(&b, "gishflow_badge_holders{badge=%q} %d\n", badge, count)
		}
	}

	// Chain registry size — read-only from the in-memory registry.
	chainIds := models.ListChainIds()
	writeGauge(&b, "gishflow_chain_registry_size",
		"Number of chains currently loaded in the in-memory registry",
		len(chainIds))

	fmt.Fprintf(&b, "# HELP gishflow_scrape_timestamp_seconds Unix timestamp of the scrape\n")
	fmt.Fprintf(&b, "# TYPE gishflow_scrape_timestamp_seconds gauge\n")
	fmt.Fprintf(&b, "gishflow_scrape_timestamp_seconds %d\n", time.Now().Unix())

	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = w.Write([]byte(b.String()))
}

// writeGauge emits one HELP + TYPE + sample line for a scalar
// gauge. Kept tiny because this file's whole raison d'être is
// avoiding the official client's weight.
func writeGauge(b *strings.Builder, name, help string, value int) {
	fmt.Fprintf(b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(b, "# TYPE %s gauge\n", name)
	fmt.Fprintf(b, "%s %d\n", name, value)
}
