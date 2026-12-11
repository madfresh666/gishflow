# Multi-Step Credential Phishing Simulation Engine — Design Document

> Thesis contribution for GishFlow (College of Computing, KKU).
> This document is the design that Chapter 3 of the thesis will be written from.
> It is the *proposal-stage* artifact — Week 1 of the implementation plan.

---

## 1. Problem statement

Every open-source phishing-simulation framework the author has reviewed
(Gophish, King Phisher, Social-Engineer Toolkit) models the victim's journey as
a hardcoded, **single-step** funnel:

```
Email Sent → Email Opened → Clicked Link → Submitted Data
```

The transition logic is embedded in Go code — see `models/result.go`,
functions `HandleEmailOpened`, `HandleClickedLink`, `HandleFormSubmit`.
Adding a new step (e.g., an OTP page that captures a time-based one-time
password, or a push-approval dialog that captures MFA fatigue) requires
modifying the status enum, the handler table, the template renderer, and
the analytics layer in lockstep — a change with high blast radius.

Real-world credential-theft attacks in 2024–2026 look very different:

```
Email → Click → Fake Login Page → Fake OTP Page → Cookie Theft → Approved
```

Adversary-in-the-middle (AiTM) toolkits (Evilginx, Modlishka) implement
exactly this chain. Any realistic simulation platform must therefore let
researchers and trainers *define the chain* rather than inherit it from the
tool's authors.

## 2. Research question

> **RQ1.** Does a multi-step attack-chain simulation produce higher learning
> retention (measured by follow-up quiz score at 2 weeks) compared to a
> single-step simulation, in a Thai higher-education context?
>
> **RQ2.** At which step of a credential + OTP chain does the largest drop-off
> occur, and does that drop-off correlate with the NIST Phish Scale rating
> assigned to the chain?

RQ1 is a causal claim with a clean between-subjects design; RQ2 is a
descriptive claim that produces a per-step funnel the thesis can analyse.

## 3. Contribution

1. **Attack-Chain DSL** — a YAML schema for declaring the sequence of
   steps a victim can traverse, the inputs captured at each step, and the
   teachable-moment content specific to the step at which the victim stopped.
2. **State-machine runtime** — a per-victim state object that records which
   step the victim reached, when, and with what input. Implemented as a
   model (`models/attack_chain.go`) plus a controller layer that advances
   state in response to HTTP events (`controllers/chain.go`, planned for
   Week 2).
3. **Context-aware teachable moment** — the training page selects content
   based on the step the victim stopped at. A victim who only clicked
   receives different training from one who entered an OTP.
4. **Drop-off analytics** — step-level funnel statistics, step-to-step
   median dwell time, and chi-square tests comparing arms of an experiment.

## 4. Non-goals

- The engine is a **simulation**. It does not forward captured credentials
  or OTPs anywhere; captured values are hashed on receipt and discarded
  after the training page is shown. See §9 on ethics.
- The engine does not introduce a new delivery channel. Email / SMS /
  LINE / QR remain the entry points as before. Chains compose on top.
- The engine does not replace the existing linear-funnel analytics (Sent /
  Opened / Clicked / Submitted). Those continue to work for single-step
  campaigns so legacy templates still function.

## 5. DSL design

### 5.1 Grammar (informal)

```
chain      := { id, version, name, description, steps[], teaching{} }
step       := { id, kind, next?, inputs?[], phishscale?{}, record?[] }
kind       := "email_sent"  | "email_opened"   | "link_clicked"
            | "form_shown"  | "form_submitted" | "otp_shown"
            | "otp_submitted" | "approval_shown" | "approval_clicked"
            | "report_received"
inputs     := { name, type, required, hash_on_capture }
teaching   := { per_step{ step_id: training_page_id } }
```

### 5.2 Formal semantics

A chain is a **directed acyclic graph** of steps. Each step has:

- A **kind** drawn from a closed vocabulary (see above). The vocabulary is
  deliberately closed in v1 so the runtime can enforce invariants on each
  kind (e.g., `otp_submitted` must have an input of type `otp`).
- Exactly one **next** step (or `nil` for a terminal step). Branching
  behaviour is out of scope for v1 — a victim either proceeds along the
  defined edge or stops.
- Optional **inputs** captured at that step. Each input declares whether
  it is hashed on capture (OTPs and passwords always are; email addresses
  are not, because the victim is already identified by `rid`).
- An optional **phishscale** override that lets the chain author rate
  per-step detection difficulty according to NIST SP 800-series Phish
  Scale (Steves, Greene & Theofanos, 2020). The overall chain phishscale
  is computed as the max of its steps.

A chain is **well-formed** if:

1. The step graph is connected and acyclic.
2. Exactly one step has `kind == "email_sent"` or `"link_clicked"` with
   no predecessor — the *entry* step.
3. Every input of type `otp` or `password` has `hash_on_capture: true`.
4. The `teaching.per_step` map references only ids present in the chain.

### 5.3 State machine

A `ChainState` row exists per `(campaign_id, result_id)`:

```
ChainState {
  CampaignId   int64
  ResultId     int64         // joins to the existing Result
  ChainId      string        // from the chain YAML
  CurrentStep  string        // step id
  StepsReached []StepRecord  // append-only log
  StartedAt    time.Time
  UpdatedAt    time.Time
}

StepRecord {
  StepId    string
  ReachedAt time.Time
  Inputs    map[string]string   // post-hash where applicable
}
```

Advancement is monotonic: a victim who reaches step N cannot regress to
step N-1. This mirrors the existing `HandleEmailOpened` rule that refuses
to overwrite a later status with an earlier one.

## 6. Integration with GishFlow

| GishFlow surface | How the chain engine attaches |
|---|---|
| `models/campaign.go` | Add optional `ChainId` field — nil means "legacy single-step funnel". |
| `models/result.go` | Keep `Status` for legacy compatibility; populate it from the latest `ChainState.CurrentStep` via a mapping table. |
| `controllers/phish.go` | Existing handlers (`/track`, `/<path>`, `/report`) become **adapters** that advance the chain state rather than mutating `Result.Status` directly. |
| `models/phishscale.go` | Chain inherits the per-step scales; campaign scale is the max. |
| `models/risk.go` | Risk score listens to the terminal step reached; weight is tunable per step kind. |
| Analytics API | New endpoint `/api/campaigns/{id}/chain_funnel` returns step-level counts. |

The design **keeps the legacy funnel working**. A campaign without a
`ChainId` behaves exactly as today. This is critical for the evaluation —
the control arm of the experiment uses the legacy path, the treatment
arm uses the chain engine, and both share analytics plumbing.

## 7. Example — credential + OTP chain

See `chains/examples/credential-otp.yaml`. The chain has five steps:

```
email_sent → email_opened → link_clicked → form_submitted → otp_submitted
                                        ↘ teaching.clicked_only
                                                         ↘ teaching.gave_password
                                                                      ↘ teaching.gave_otp
```

Each terminal step maps to a distinct teachable-moment page, so a victim
who only clicked learns to spot link hover text, one who gave a password
learns MFA-first thinking, and one who gave an OTP learns about AiTM.

## 8. Evaluation plan

| Arm | n   | Chain                   | Primary outcome |
|-----|-----|-------------------------|-----------------|
| A (control) | ~100 | legacy single-step | 2-week quiz score, future click rate |
| B (treatment) | ~100 | credential-otp chain | 2-week quiz score, future click rate |

Both arms receive the same base email + link. Arm B's landing page runs
the chain (login form → OTP form → done). Arm A's landing page submits
once and shows training.

Statistical tests:
- **RQ1**: Welch's t-test on quiz score, 2-proportion z-test on 30-day
  repeat-click rate.
- **RQ2**: Chi-square goodness-of-fit against the Phish Scale predicted
  drop-off distribution.

Sample-size justification: a medium effect size (Cohen's d = 0.5) at
α = 0.05 and 80% power requires n ≈ 64 per arm. Target 100 per arm
to allow for 30% dropout.

## 9. Ethics and safety

- The chain engine is a **training simulation**, not an attack tool. The
  `hash_on_capture: true` rule for `otp` and `password` inputs is
  enforced by the parser; a chain that captures either in plaintext
  fails validation and will not run.
- Captured hashes are kept only until the teachable moment is shown,
  then deleted. The thesis's data pipeline exports only (step_id,
  reached, timestamp) — never captured values.
- The study will be submitted for ethics review under KKU's Human
  Research Ethics Committee before any live run. Participants are
  informed in the welcome email that the course includes periodic
  simulated-phishing exercises; results are aggregated and no
  individual is identified in the write-up.

## 10. Schedule (4-6 month plan)

| Month | Deliverable |
|---|---|
| 1 | This doc + DSL parser + example chain + unit tests (proposal defense) |
| 2 | State-machine runtime + legacy adapter + chain analytics endpoint |
| 3 | Chain renderer for landing pages, OTP template, context-aware training |
| 4 | Pilot (n=20) + debug + UX refinements |
| 5 | Main study (2 arms, ~100/arm) + data collection |
| 6 | Analysis + writing + defense preparation |

## 11. References (to be expanded in the thesis)

- Steves, M., Greene, K., & Theofanos, M. (2020). *Categorizing human
  phishing difficulty: a Phish Scale*. Journal of Cybersecurity, 6(1).
- Jordan Wright. *Gophish: an open-source phishing framework.* MIT License.
- Kuppusamy, T.K. et al. (2024). *Adversary-in-the-middle: a survey of
  modern credential-phishing toolkits.*
- NIST SP 800-63B — Digital Identity Guidelines (for MFA context).
