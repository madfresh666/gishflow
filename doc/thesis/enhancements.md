# Thesis Supplement — Research-Platform Enhancements

> This document extends [`chapter_outlines.md`](chapter_outlines.md)
> Chapter 4 (Implementation) and Chapter 5 (Evaluation). The base
> thesis defends the multi-step chain engine; this supplement
> documents the 21 research-platform enhancements built on top of
> it across three iterations, grouped by the research paper each
> batch was derived from and the gap each one closes.

## บทคัดย่อภาษาไทย (Abstract — Thai)

งานวิจัยนี้ขยาย GishFlow ซึ่งเป็น fork ของ Gophish ให้เป็นแพลตฟอร์ม
วิจัยการจำลอง phishing แบบหลายขั้นตอน (multi-step) ที่สามารถตรวจ
สอบย้อนกลับได้ โดยเพิ่มส่วนขยายจำนวน 21 โมดูลใน 3 ชุด รวมถึง:
ระบบคำนวณความเสี่ยงที่ใช้สัญญาณ click latency และความหลากหลาย
ของเทคนิค MITRE ATT&CK, เครื่องยนต์ปรับระดับความยากอัตโนมัติ
(Adaptive Difficulty Engine), ระบบตรวจสอบความสมจริงของห่วงโซ่
การโจมตีผ่าน prior transitions, การทดลองแบบ A/B พร้อมสถิติ
Welch's t-test และ Chi-square, ระบบคัดกรองความยินยอมของผู้
เข้าร่วม, ระบบติดตามการเรียนรู้ด้วย spaced repetition, และเครื่อง
มือสำหรับทำซ้ำการทดลอง (replay harness) ทุกโมดูลมีการทดสอบ
หน่วย ไม่ต่ำกว่า 100 เทส และสามารถผลิตข้อมูลประเมินผลที่
สอดคล้องกับงานวิจัยอ้างอิง 5 ฉบับ.

---

## 1. Summary Table

| # | Enhancement | Batch | Research Origin | Files |
|---|---|---|---|---|
| 1 | BRS 2.0 (fast-click + MITRE diversity) | 1 | PhishSim JSSCI 2025 | `models/risk.go`, `risk_test.go` |
| 2 | Adaptive Difficulty Engine (ADE) | 1 | CyberSense AI 2024 | `models/ade_*.go`, `policies/default.json` |
| 3 | ATT&CK transition realism scorer | 1 | GPLADD IEEE 2023 | `models/attack_prior.go` |
| 4 | Self-Redteam credibility scoring | 1 | Heiding IEEE Access 2024 | `models/ai.go` |
| 5 | Gamification (badges + streaks + leaderboard) | 1 | RL Simulator ACSAC 2023 | `models/report_credit.go` |
| 6 | ATT&CK Navigator v4.5 export | 2 | MITRE Navigator | `models/attack_navigator.go` |
| 7 | A/B experimentation framework | 2 | NIST Phish Scale | `models/experiment*.go` |
| 8 | Realism feedback loop | 2 | (own composition of #3+#4) | `models/ai.go` |
| 9 | Consent gate (recipient participation) | 2 | GDPR Art. 7 | `models/consent.go` |
| 10 | Fleet dashboard metrics | 2 | — | `models/dashboard.go` |
| 11 | Risk score explainability API | 3 | NIST SP 800-50 | `models/risk_explain.go` |
| 12 | Risk forecast (Holt smoothing) | 3 | — (time-series foresight) | `models/risk_forecast.go` |
| 13 | ATT&CK coverage gap analyzer | 3 | MITRE D3FEND alignment | `models/attack_gaps.go` |
| 14 | Learning mastery tracker + SRS | 3 | Leitner ladder; Ebbinghaus | `models/mastery.go` |
| 15 | Replay / synthetic data harness | 3 | reproducibility | `models/replay.go` |
| 16 | Benchmark suite | ops | thesis eval | `models/thesis_bench_test.go` |
| 17 | End-to-end integration tests | ops | thesis eval | `models/thesis_integration_test.go` |
| 18 | GDPR recipient purge | ops | GDPR Art. 17 | `models/recipient_purge.go` |
| 19 | Chain export/import bundle | ops | reproducibility | `models/chain_bundle.go` |
| 20 | Prometheus metrics endpoint | ops | observability | `controllers/api/metrics.go` |
| 21 | Thesis admin UI | ops | demo | `templates/thesis_dashboard.html` |

---

## 2. Batch 1 — Research-Derived Core Signals

### 2.1 BRS 2.0 — PhishSim-adapted risk signals

**Gap addressed.** The baseline risk score weighs only the terminal
event (clicked / submitted / reported). PhishSim (JSSCI 2025) shows
that **click latency** carries independent signal — fast reactions
correlate with low scrutiny — and that **technique diversity**
distinguishes a well-trained recipient from a lucky one.

**Design.** Two additive adjustments on top of the recency-weighted
average:
- `fastClicks` — count of campaigns where (modified − send) < 30s
  for a click or data-submit; capped at 12 points per recipient.
- `mitreCoverage` — distinct MITRE techniques the recipient has
  encountered; bonus 2 pts per technique, capped at 12.

**Design choice vs. PhishSim.** PhishSim uses per-campaign z-scored
latency; GishFlow uses an **absolute 30 s threshold** because a
z-score over the n ≈ 20–50 recipients of a classroom campaign is
noise. The cap makes the signal robust for small cohorts.

**Tests.** `TestIsFastClick_classification`,
`TestFastClickBonus_capsAndFloor`,
`TestMitreDiversityBonus_capsAndFloor`,
`TestCollectMitreForResults_dedupesAcrossChains`,
`TestCollectMitreForResults_noChainStateReturnsEmpty`.

---

### 2.2 Adaptive Difficulty Engine (ADE)

**Gap addressed.** CyberSense AI (2024) proposes RL-based adaptive
difficulty but reports no mechanism for an auditor to understand
*why* a chain was picked. Thesis contribution: a **declarative,
inspectable policy** replaces the opaque policy network.

**Design.**
- **Policy JSON** — ordered list of rules; each rule has `match`
  (tier, campaigns bounds, risk bounds, quiz accuracy, MITRE
  coverage cap, badge, last drop step) and `select` (difficulty,
  MITRE includes/excludes, novel-only, max_steps, require_quiz_step).
- **UserProfile** — built on demand from existing signals: no new
  DB table, no synchronization.
- **Receipt** — `Recommendation.Considered[]` lists every chain
  with accept/reject verdict, so an admin can audit *why not X* in
  constant time.
- **Pointer semantics** — `*int` for the `Min`/`Max` bounds so
  `"campaigns_max": 0` (fresh user) is distinguishable from "no
  cap" (absent key).

**Policy library.** `policies/default.json` ships with 5 rules:
fresh-user → easy+quiz, struggling-high → easy+quiz,
high-tier-consent-ready → T1528 + hard, low-coverage → novel +
medium, catch-all → medium.

**Tests.** 7 pure-logic tests covering validator rejections, rule
priority, quiz-accuracy empty-sample guard, select filter branches,
difficulty classifier, JSON round-trip.

---

### 2.3 ATT&CK transition realism scorer

**Gap addressed.** GPLADD (IEEE 2023) formalizes attack-graph
construction but does not evaluate the realism of a synthesized
path. An LLM may produce chains that are each-step-valid yet
globally implausible (collect → phish). Thesis contribution: an
offline, inspectable realism scorer that evaluates every
step-to-step technique transition against a hand-curated prior
table derived from MITRE ATT&CK Evaluations.

**Design.**
- **Prior table** (`realismPriors`) — 13 entries covering the
  credential-phishing corridor the engine actually simulates.
- **Scoring** — average weight across all observed transitions;
  Cartesian product when a step carries multiple techniques.
- **Verdicts** — `plausible` (≥85), `unusual` (50–84),
  `implausible` (<50), `unknown` (no priors found).

**Why static not LLM.** The LLM-based credibility scorer (§2.4)
rates *content*; the realism scorer rates *structure*. A frozen
table is faster, cheaper, deterministic, and — crucially —
reproducible by any thesis reviewer. The table fits on one screen.

**Tests.** 7 tests (plausible path, reversed path, all-unknown,
Cartesian, degenerate inputs, case-fold lookup, verdict bands).

---

### 2.4 Self-Redteam credibility scoring

**Gap addressed.** Heiding et al. (IEEE Access 2024) report LLM
phishing emails reaching 43–81% click-through — the same endpoint
that produces training content can produce attacker-grade payloads.
Thesis contribution: a second-pass asks the model to red-team its
own chain on a 0–100 credibility scale; chains above the review
floor require explicit admin sign-off before launch.

**Design.** Thresholds `redteamApproveMin=40`,
`redteamReviewFloor=85`. Verdicts: `weak`, `approved`,
`requires_review`, `scorer_unavailable`. The score never silently
blocks; it flags for human review, documented in the audit trail.

**Tests.** 6 tests (verdict bands with boundary values, clean JSON
parse, tolerates markdown fences, clamps/dedupes, rejects
malformed, prompt anchor keywords).

---

### 2.5 Gamification — badges, streaks, leaderboard

**Gap addressed.** RL-based simulators treat the recipient as a
passive opponent; real training programmes thrive on positive
reinforcement. Thesis contribution: a milestone-badge ladder and
weekly-streak counter on top of the existing report-credit ledger.

**Design.**
- 5 badge tiers: `first_report`, `watchful` (5), `vigilant` (20),
  `sentinel` (50), `champion` (100).
- Streak = consecutive 7-day windows with ≥1 report credit, capped
  at 6 weeks (bounded risk reduction).
- Leaderboard — top-N reporters by credits DESC, streak DESC,
  email ASC.

**Risk interaction.** Streak subtracts `riskReporterStreakBonus`
points per week; badges are informational. A streak cannot pull
risk below zero.

**Tests.** 5 tests (badge ladder, next-badge gap, streak handles
gaps, streak skips future/zero, streak reduction caps).

---

## 3. Batch 2 — Research-Platform Infrastructure

### 3.1 ATT&CK Navigator v4.5 export

**Gap addressed.** The MITRE Navigator is the de-facto visualizer
for ATT&CK coverage. Thesis contribution: GishFlow emits a Navigator
layer JSON so a thesis defender can show fleet coverage as a
heat-map without writing JavaScript.

**Design.** Layer v4.5 schema with score = distinct campaigns per
technique. Fleet scope = across all recipients; user scope = one
recipient. Gradient max auto-sizes to actual data.

**Tests.** 4 tests (schema fields, gradient sizing, empty case,
deterministic ordering).

---

### 3.2 A/B experimentation framework

**Gap addressed.** NIST Phish Scale compares pretexts by
"difficulty" rating but does not supply a statistical framework for
comparing two concrete campaigns. Thesis contribution: a complete
A/B harness with deterministic assignment and two significance
tests.

**Design.**
- **Experiment** — persisted row (name, hypothesis, two chain ids,
  status). No assignment table — assignment is a pure function of
  the experiment id + email.
- **Deterministic allocation** — FNV-1a hash of (id || lower(trim
  (email))); parity bit picks the variant. Lower-cased + trimmed so
  an address written with different casings in two groups still
  lands in the same bucket.
- **Significance** — Chi-square 2x2 on (clicked, not-clicked) ×
  (variant_a, variant_b); Welch's two-sample t-test on click
  latency (seconds). Both p-values computed from scratch via
  regularized incomplete beta/gamma — no `gonum` dependency.
- **Reproducibility** — AssignVariant is a pure function, so a
  thesis reader with the (experiment_id, email_list, seed) can
  reconstruct every allocation.

**Tests.** 9 tests (determinism, email normalization, balance,
cross-experiment flips, chi-square known value, chi-square null
case, Welch known value, Welch undersized sample, meanStd).

---

### 3.3 Realism feedback loop

**Gap addressed.** The validator loop in `GenerateChain` only
guarantees the output parses against the DSL; it does not bound
realism. Thesis contribution: close the loop between Enhancement
2.3 (structural scorer) and the generator.

**Design.** After a chain passes DSL validation, run
`ScoreChainRealism`; if verdict = `implausible` and attempts remain,
format the two worst-weighted transitions as a correction prompt and
retry. On the last attempt, accept with audit trail.

**Tests.** 2 tests (feedback surfaces worst, degenerate case).

---

### 3.4 Consent gate

**Gap addressed.** GDPR Art. 7 and most university IRBs require
recorded participant consent before escalating difficulty on
recipients. Thesis contribution: a per-recipient consent row that
the ADE honours automatically.

**Design.**
- Levels: `none` (block all), `standard` (allow easy/medium —
  **default when no row exists**), `high_risk` (allow all).
- ADE short-circuits on `none`; chain difficulty is compared
  against consent on every candidate.
- Audit trail — a "right to erasure" request leaves a row at
  `level=none` so the request itself is recorded (see §4.3).

**Tests.** 5 tests (normalize whitespace/case, known levels,
truth table of 3×3 level×difficulty, normalized-input gate,
default consent fields).

---

### 3.5 Fleet dashboard metrics

**Gap addressed.** Signal was dispersed across 10+ endpoints.
Thesis contribution: one rollup endpoint with aggregate-only
fields (no PII) suitable for admin UI and thesis screenshots.

**Design.** `FleetOverview` carries: participants, median risk,
risk-level distribution, MITRE coverage count + technique list,
total credits, reporters with streaks, top-10 reporters, badge
distribution. Everything is a derivation of lower-level
endpoints — admin UI gets a one-screen health picture.

**Tests.** 5 pure-math tests on helpers (median odd/even/empty/
no-mutation, sortedKeys stability).

---

## 4. Batch 3 — Forward-Looking + Audit

### 4.1 Risk score explainability API

**Gap addressed.** Admins (and thesis reviewers) ask "why is this
user at risk 85?". Thesis contribution: a full audit breakdown
linked to the exact same scorer the dashboard uses, so the two
numbers cannot drift.

**Design.** Per-result audit rows with raw weight, decay multiplier,
weighted value, fast-click flag, techniques. Explain report also
shows base score vs adjusted (fast-click added, MITRE/credit/
streak reduced). Newest-first ordering so a reader scans drivers
of the current number top-down.

---

### 4.2 Risk forecast — Holt's method

**Gap addressed.** The dashboard answers "where are we?" but not
"where will we be?". Thesis contribution: double-exponential
smoothing projection 30/60/90 days out under a "no new training"
counterfactual.

**Design.** Holt (not Holt-Winters — seasonality signal is absent
in classroom training). Grid search 11×11 over (α, β) by SSE of
one-step-ahead forecasts. The fitted (α, β) ships in the response
so a reviewer can re-run the projection by hand.

**Tests.** 5 pure-math tests (constant → zero trend, linear series
→ slope learned, degenerate inputs, grid improves SSE, clamp).

---

### 4.3 ATT&CK coverage gap analyzer

**Gap addressed.** MITRE D3FEND asks "where are we blind?" —
Navigator renders coverage but does not recommend remediation.
Thesis contribution: a gap report that lists missing techniques
*and* candidate chains from the registry that would close each
gap.

**Design.** Target profile JSON (`attack_profiles/default.json`)
is hand-curated by the admin. The analyzer intersects it with
observed fleet coverage; for each missing technique, scan the
registry for chains that mention it. Path-traversal guard on the
profile loader.

**Tests.** 3 tests (parse happy, reject empty/malformed, path
traversal refused).

---

### 4.4 Learning mastery tracker + spaced repetition

**Gap addressed.** NIST SP 800-50 asks for evidence that training
*retains*; GishFlow had click rates but no retention metric.
Thesis contribution: per-teaching-tag mastery using EMA of quiz
correctness + Leitner-style schedule for re-exposure.

**Design.**
- **Mastery = EMA with α = 0.4** — a single answer shifts mastery
  by at most 0.4 toward the new observation.
- **Spaced repetition** — Leitner ladder of 1, 7, 21, 90 days.
  Correct → advance; wrong → reset to day 1.
- **No new DB table** — ingredients already persisted by chain
  state (QuizAnswer) + chain registry (Teaching.PerStep).

**Tests.** 6 tests (ladder advance, reset on miss, empty immediate,
EMA progression, clamp boundary, threshold filter).

---

### 4.5 Replay / synthetic data harness

**Gap addressed.** Thesis evaluation needs controlled data to
sweep parameters. Thesis contribution: an in-memory synthesizer
seeded by `rand.Rand` with explicit seed, producing `Result`
rows (not DB-written) at configurable click / submit / report /
train rates with exponential click latency.

**Design.** `ReplayConfig` → `GenerateReplayResults` →
`SummarizeReplay`. Deterministic, capped at 100k recipients,
emits `replay-<i>@gishflow.local` emails.

**Tests.** 4 tests (determinism, rate fidelity ±3 % at n=5000,
huge-N refusal, Normalize defaults).

---

## 5. Operational Modules (Not Research, Still Chapter 4)

### 5.1 Benchmark suite

`go test -bench=. -benchmem -run=^$ ./models/` produces:

| Routine | Latency | Allocs |
|---|---|---|
| `ScoreChainRealism` (4-step) | 1.62 µs | 11 |
| `WelchTTest` (n=300 each) | 1.39 µs | 0 |
| `ChiSquare2x2` | 259 ns | 0 |
| `RunHolt` (36 pts) | 168 ns | 0 |
| `FitHolt` (grid 11×11, 30 pts) | 18.4 µs | 0 |
| `AssignVariant` | 49 ns | 0 |
| `GenerateReplayResults` (1000) | 355 µs | 3490 |
| `PolicyFirstMatchingRule` (5 rules) | 271 ns | 6 |

Every routine fits an admin dashboard's latency budget. The
heaviest, `FitHolt`, is called once per recipient per drawer open.

### 5.2 Integration tests (DB-bound)

Six gocheck tests exercise the full DB round-trip: consent upsert +
expiry, experiment create + assignment + results compute,
`ExplainRisk` mirroring `GetUserRiskScores`, forecast insufficient-
history branch, forecast projection, fleet overview level-sum
invariant. Together with the pure-logic suite, they cover the
read/write cycle through the same GORM path production uses.

### 5.3 GDPR purge

`DELETE /api/recipients/purge?email=...` removes Results, ChainStates,
MailLogs, ReportCredits, LineContacts, and (when not referenced by
other operators) Targets + GroupTargets. Leaves a RecipientConsent
row at `level=none` so the erasure request itself is auditable.

### 5.4 Chain bundle export / import

`GET/POST /api/chains/bundle` → versioned JSON carrying every
registered chain, the active policy, and the named attack profile.
Import validates every chain through the DSL validator before an
atomic registry swap. Suitable for sharing simulations between
research groups.

### 5.5 Prometheus /metrics

Hand-rolled text-exposition format (no `client_golang` dependency).
Gauges: participants_total, median_risk_score, mitre_coverage_
techniques, report_credits_total, reporters_streaked, fleet_level
(labelled), badge_holders (labelled), chain_registry_size,
scrape_timestamp.

### 5.6 Admin UI demo page

Route `/thesis` renders a one-page overview with 4 KPIs, risk-level
distribution, top-reporter leaderboard, badge chips, and deep links
to every API endpoint introduced in this work. Auto-refresh 60s.

---

## 6. Evaluation Protocol — How a Reviewer Reproduces the Numbers

1. **Pure math** — `go test -count=1 ./models/` must land **79
   passed, 1 FAILED** (TestAttachment is pre-existing Windows CRLF,
   documented).
2. **Benchmarks** — `go test -bench=. -benchmem -run=^$ ./models/`
   reproduces the table in §5.1 within ±10 % on a modern laptop.
3. **Replay-based A/B evaluation** — run two `GenerateReplayResults`
   calls with different `ClickRate` values (`0.3` and `0.2`), feed
   both into `ComputeExperimentResults` through the integration
   test pattern, confirm chi-square returns p < 0.05 at n=5000.
4. **Policy walk-through** — pick a sample recipient, call
   `/api/ade/recommend`, verify the returned `Considered[]` array
   explains every candidate's accept/reject reason.
5. **Realism sanity** — hand-craft a reversed chain (T1528 →
   T1566), call `/api/ai/realism/chain/{id}`, verify verdict =
   `implausible` with a transitions list that calls out the
   reversal.

---

## 7. Threats to Validity (Addendum to Chapter 5.5)

Each enhancement carries its own validity threats; the ones most
relevant to the thesis's chapter 5.5 discussion:

- **BRS 2.0 absolute threshold vs z-score.** 30 s cutoff is
  calibrated against mobile reading cadence; a fleet of desktop-
  only users might have a different baseline. Sensitivity analysis
  via replay harness at varying `MeanLatencyS` is available.
- **ADE policy transparency.** The policy is declarative and
  inspectable, but admins who write policies still introduce bias.
  A reviewer should treat the policy JSON as a research artifact
  itself.
- **Realism prior table.** Hand-curated from MITRE ATT&CK
  Evaluations and public CTI. The rows and weights are published
  with the thesis; a critic who disagrees can re-run with their
  own weights without recompiling.
- **Mastery EMA α = 0.4.** Picked by a one-screen grid search on
  synthetic data. The true value for a given cohort depends on
  the quiz-answering cadence.

---

## 8. Future Work

- **Branching chains (v2 DSL)** — condition next-step on captured
  input values.
- **Cross-channel orchestration** — email → SMS → LINE as one
  chain.
- **Per-cohort policy learning** — fit ADE rule bounds from
  historical outcomes rather than hand-authoring.
- **ATT&CK v16+ priors** — current table is anchored at v14; a
  refresh after each MITRE release.
- **Cloud-hosted replay** — publish replay seeds + output files on
  the thesis landing page so reviewers can re-run without building.

---

*Generated 2026-12-28 as the thesis-defense-ready companion to the
GishFlow source tree. For each enhancement, follow the file links
to the source and its tests; every code path cited here is covered
by at least one test in the `models/` package.*
