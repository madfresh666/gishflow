# Chapter 3 — System Design (บทที่ 3 การออกแบบระบบ)

This chapter presents the design of GishFlow's chain engine (§3.1
and §3.2), the DSL in which chains are expressed (§3.3), the state
machine that advances a victim through a chain (§3.4), the
adaptive-difficulty policy language (§3.5), the ethics regime
(§3.6), and the integration surface that preserves backward
compatibility with the baseline Gophish data model (§3.7).

## 3.1 Problem Statement

The baseline Gophish data model represents a campaign outcome as a
single `Result.Status` field that advances through five terminal
states. Any training programme built on this model inherits two
limitations: it cannot distinguish victims by *where* they stopped
in a multi-step interaction, and it cannot select training content
by that stopping point. Chapter 1 argued that both limitations
are observable in field deployments at Khon Kaen University. This
chapter proposes a design that lifts both.

The design rests on three commitments. **First**, the chain engine
is additive: the existing `Result` table is preserved and
*mirrored* by a parallel `chain_states` table. Campaigns that do
not reference a chain behave identically to the baseline. This
commitment is necessary for incremental rollout and for the
pilot's A/B arm to use the baseline as a control. **Second**, the
chain is declarative: an administrator authors a JSON file and the
engine validates it against a formal grammar at load time, before
any recipient interacts with it. This commitment rules out an
entire class of runtime errors by construction. **Third**, no
plaintext secret is ever persisted. The DSL marks each
sensitive-input field (`password`, `otp`) with a mandatory
`hash_on_capture` boolean, and the validator rejects any chain
that captures such a field with the flag unset.

## 3.2 Requirements

### Functional requirements

- **F1 — Express a multi-step chain.** The DSL must allow an
  administrator to describe an attack as a sequence of steps with
  explicit transitions.
- **F2 — Advance a victim.** Given an incoming HTTP interaction
  tied to a recipient's `rid` token, the engine must advance the
  recipient's `ChainState` to the step the interaction corresponds
  to.
- **F3 — Record drop-off.** When a campaign completes, the engine
  must report the terminal step for every participant so that
  drop-off can be aggregated per step.
- **F4 — Select training by terminal step.** When a victim reaches
  the end of their trajectory, the training page shown to them
  must be selected by the step at which they stopped.
- **F5 — MITRE annotation.** Each step must carry zero or more
  MITRE ATT&CK technique identifiers so that coverage reporting
  (Enhancement #6) can roll up across chains.

### Non-functional requirements

- **N1 — Legacy compatibility.** Campaigns that do not reference a
  chain must continue to use the terminal-state funnel unchanged.
- **N2 — Ethics invariant on secret capture.** No plaintext
  password or OTP may be written to any persistent store. This
  invariant is enforced at parse time by the DSL validator.
- **N3 — Reproducibility across builds.** The chain engine's
  behaviour on a given chain file and a given sequence of
  interactions must be deterministic. Where randomness is
  introduced (e.g., A/B variant assignment), it must be seeded by
  explicit inputs (the experiment id + recipient email).
- **N4 — Admin / phish separation.** Admin endpoints run on a TLS-
  terminated listener bound to a separate port from the phishing
  endpoints. A chain cannot be edited through the phishing
  listener.
- **N5 — Append-only migrations.** Each schema change is a new
  goose migration with no in-place alteration of existing tables.

## 3.3 DSL Grammar and Semantics

A chain is a JSON object with four top-level fields: `id`,
`version`, `name`, and `steps`, plus an optional `teaching` block.
The grammar is enforced by `ParseChainJSON` and the `Validate`
method on the parsed struct.

### Step kinds

The DSL uses a *closed vocabulary* of step kinds so that the
engine never has to cope with an unexpected step type. The
vocabulary, defined as string constants in `attack_chain.go`, is:
`email_sent`, `email_opened`, `link_clicked`, `form_shown`,
`form_submitted`, `otp_shown`, `otp_submitted`, `approval_shown`,
`approval_clicked`, `report_received`. Each kind corresponds to a
specific HTTP interaction or a specific Gophish event that the
engine listens for on the phishing listener.

### Inputs and the hash-on-capture invariant

A step may declare zero or more `inputs`. Each input has a `name`,
a `type` (`email`, `password`, `otp`, or `text`), a `required`
flag, and a `hash_on_capture` flag. The validator enforces two
invariants: inputs of type `password` and `otp` must set
`hash_on_capture: true`, and the engine's capture code hashes
such inputs with SHA-256 before writing. The invariant is tested
at both the validator level (`TestValidate_rejectsCapturingPasswordWithoutHashOnCapture`)
and the runtime level (`TestHashInputs_appliesChainDeclaredHashing`,
`TestHashCapture_isDeterministic`).

### Transitions

Each step carries an optional `next` field naming the step to
advance to after it completes. Multiple steps may share a
successor, and a terminal step omits `next`. The validator
enforces that:

- exactly one step has no incoming `next` reference (the entry
  step);
- no cycles exist in the step graph;
- every `next` reference resolves to a defined step.

The grammar is a directed acyclic graph (DAG), not a tree — a
valid chain may branch (two different clicks lead to two different
form variants) and converge (both variants lead to the same
submission step).

### Teaching block

The optional `teaching.per_step` block is a map from a step id to
a training-page basename. When a victim's trajectory ends at a
step with an entry in this map, the engine selects the named
training page. Three variants ship with the engine:
`train_clicked_only.html`, `train_gave_password.html`, and
`train_gave_otp.html`, each addressing the habit that failed at
the corresponding step. The validator rejects a teaching entry
that references an undefined step.

### MITRE annotations

Each step carries an optional `mitre` array of ATT&CK technique
ids. The validator rejects an entry that does not match the
pattern `T\d{4}(\.\d{3})?`. The ids propagate into coverage
reporting (`MitreTechniques()` deduplicates and sorts across the
chain's steps) and into the realism scorer's prior table lookup
(Enhancement #3). An unknown id does not cause rejection — the
realism scorer surfaces it as `unknown` rather than refusing to
score the chain, which is the right behaviour for a thesis
prototype that may be exercised on a newer ATT&CK release than
the scorer's priors were curated against.

## 3.4 State Machine

The per-victim state machine is persisted as a `ChainState` row
keyed by `(campaign_id, result_id)` with the current step id, the
chain id, and a JSON-encoded log of step records. The log is
append-only; a step never leaves the log once added.

### Advance semantics

The core transition is `(*ChainState).Advance(chain, stepId,
inputs)`, which transitions the state to the named step provided
three invariants hold:

- **Monotonicity.** The named step must be reachable from the
  current step via the chain's `next` graph. If the named step
  precedes the current one — the `ErrRegressionBlocked` case —
  the transition is refused. This rules out replay attacks where
  a recipient reloads an earlier phase of the attack to re-fire
  teaching content.
- **Idempotence.** Advancing to the current step is a no-op, not
  an error, so that a duplicate HTTP request from the browser does
  not duplicate the log.
- **Hash before persist.** The `inputs` map is passed through
  `hashInputs` before the step record is appended. If the chain's
  declared `hash_on_capture` invariant is violated, `hashInputs`
  returns an error and the transition is refused.

The three invariants are documented in the code comment above
`Advance` and tested individually in `chain_state_test.go`.

### Quiz answers

When a step hosts a quiz (an optional `quiz` object with
`question`, `choices`, and `correct` index), the recipient's
answer is recorded in a parallel `QuizAnswers` map keyed by step
id. The correctness bool is computed at capture time so that the
retention analysis in Chapter 5 and the mastery tracker
(Enhancement #14) do not need to re-read the chain file.

### Initialisation

`GetOrCreateChainState(campaignID, resultID, chain)` is the sole
constructor. It returns an existing state if one exists for the
`(campaign, result)` pair, otherwise it creates a new state
positioned at the chain's entry step. The call is idempotent so
that a repeated HTTP request against the entry step does not
duplicate the row.

## 3.5 Adaptive Difficulty Engine Policy Language

The ADE (Enhancement #2) is driven by a declarative JSON policy
with ordered rules. Each rule has a `match` block (predicates on
the user profile) and a `select` block (constraints on the chain
chosen). The matcher scans rules top to bottom and returns the
first matching rule; the first rule's `select` block then filters
the chain registry.

### Match predicates

The predicates are intentionally few and explicit so an auditor
can scan a policy and know what fires:

- `tier` — exact string match (case-insensitive) against the risk
  tier (Low / Medium / High / Critical).
- `tier_in` — OR over an array of tiers.
- `campaigns_min` / `campaigns_max` — inclusive bounds on the
  number of campaigns the recipient has participated in. Both are
  pointer-typed (`*int`) so that an absent field (nil) is
  distinguishable from an explicit `0` — a critical distinction
  for the "fresh-user" rule that fires on `campaigns_max: 0`.
- `risk_score_min` / `risk_score_max` — pointer-typed bounds on
  the recipient's current risk score.
- `quiz_accuracy_max` — pointer-typed cap on the recipient's
  running quiz accuracy. The matcher additionally refuses to
  match the rule if the recipient has answered zero quizzes
  (`QuizAnswered == 0`) so that the default zero accuracy does
  not spuriously fire the predicate.
- `last_drop_step` — case-insensitive string match against the
  step the recipient last stopped at.
- `has_badge` — case-insensitive match against the recipient's
  current badge.
- `mitre_coverage_max` — pointer-typed cap on the number of
  distinct techniques the recipient has encountered.

### Select constraints

The `select` block carries five fields:

- `difficulty` — one of `easy`, `medium`, or `hard`. A chain's
  difficulty is derived at filter time from the number of
  sensitive-input steps it contains (0 → easy, 1 → medium, 2+ →
  hard). The difficulty classifier intentionally depends on
  *inputs* rather than *step kinds* so that adding a new kind to
  the vocabulary cannot silently re-balance the policy library.
- `mitre_includes` — every technique listed must appear in the
  chain's MITRE annotations.
- `mitre_excludes` — none of the listed techniques may appear.
- `mitre_novel_only` — every technique in the chain must be new to
  the recipient (not present in their `MitreCoverage` list).
- `max_steps` — upper bound on the chain's step count.
- `require_quiz_step` — the chain must contain at least one quiz.

### Receipt

The output of `RecommendChain(uid, email)` is not a chain id alone
— it is a `Recommendation` struct carrying the matched rule name,
the effective consent level, the computed user profile, and a
`Considered[]` list of every chain with accept/reject verdict.
The receipt makes every decision auditable; a reviewer who asks
"why not chain X?" finds the reason in constant time. The
auditability is a deliberate departure from the RL-based adaptive
difficulty literature (CyberSense AI 2024), whose decisions emerge
from a policy network and cannot be reduced to a human-readable
reason.

## 3.6 Ethics Regime

Three technical invariants constitute the ethics regime of the
platform. Each is enforced at the code level and tested.

**E1 — No plaintext secret persists.** The DSL validator rejects
chains that capture `password` or `otp` without `hash_on_capture:
true`, and the runtime `hashInputs` function hashes such fields
with SHA-256 before they enter any persistent store. The
invariant is tested at both levels.

**E2 — Consent gate on escalation.** The consent gate (Enhancement
#9) records a per-recipient consent level — `none`, `standard`
(the default when no row exists), or `high_risk` — and the ADE's
`chainMatchesSelect` refuses to recommend a chain whose difficulty
exceeds the consent level. A recipient at `standard` can
participate in `easy` and `medium` chains; `hard` chains require
explicit `high_risk` consent. The default is permissive enough
to not disrupt existing training programmes while gating the
escalation that modern multi-step chains represent.

**E3 — Right to erasure.** A `DELETE /api/recipients/purge?email=`
endpoint (Enhancement #18) removes every row that identifies the
recipient — Results, ChainStates, MailLogs, ReportCredits,
LineContacts, and (where not referenced by other operators)
Targets + GroupTargets. The erasure leaves a single
`RecipientConsent` row at `level=none` so that the erasure
request itself remains auditable — a programme that erased the
record of the erasure would silently lose evidence of compliance.

Beyond these three invariants, the admin and phishing listeners
are physically separated (default ports 3333 admin / 8080 phish)
and the admin listener requires TLS termination in production.
The chain registry and the policy slot cannot be mutated through
the phishing listener; only through the admin API with a logged-in
operator.

## 3.7 Integration Surface

The design preserves backward compatibility with the baseline
Gophish data model through two mechanisms.

**Table parallelism.** A `ChainState` row mirrors the information
that a `Result.Status` carries, but does not replace it. Advancing
through a chain also advances the paired `Result.Status` so that
the legacy dashboard and the legacy analytics endpoints continue
to work unchanged. Campaigns that do not reference a chain write
no `ChainState` row and the legacy path is unmodified.

**Chain registry at startup.** The chain registry (`chain_
registry.go`) loads JSON files from a configurable directory at
startup. A missing directory is logged as info, not as error, so
that a vanilla Gophish deploy that does not use chains can come up
cleanly. A file that fails to parse is logged as an error and the
registry refuses to swap in the batch until every file validates —
this is a thesis-prototype choice that prefers a loud startup
failure over a half-updated runtime.

**Analytics endpoints as additions.** The thesis endpoints are
new (`/api/ade/*`, `/api/experiments/*`, `/api/attack/*`,
`/api/risk/*`, `/api/mastery`, `/api/dashboard/overview`,
`/api/metrics`, `/api/chains/bundle`, `/api/consent`,
`/api/recipients/purge`) and never overlap with the baseline
Gophish endpoints. A client that queries only the baseline
endpoints sees no difference in behaviour.

The integration surface is intentionally small so that upstream
Gophish changes merge cleanly. Chapter 4 describes the
implementation of each contract introduced here.
