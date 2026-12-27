# Defense Brief — 15-Minute Talk Outline

> One slide per minute. Every bullet is a talking point, not the
> bullet shown on screen. Referenced files sit under `doc/thesis/`
> or in the code; follow those links for the evidence.

## Slide 1 — Title (0:00)

- GishFlow: a multi-step, consent-aware phishing simulation
  platform for Thai higher-education training programmes.
- Supervisor + committee acknowledgement.

## Slide 2 — Problem (1:00)

- Existing simulators model ONE step: did they click yes/no.
- Real adversaries walk through ≥4 steps (AiTM example).
- Training that fires once at the click moment misses the
  teachable moment at every other step.

## Slide 3 — Research Questions (2:00)

- **RQ1** — does a multi-step chain improve 2-week retention?
- **RQ2** — do drop-off points cluster where the NIST Phish
  Scale predicts?

## Slide 4 — Related Work (3:00)

Five anchors — see [`enhancements.md`](enhancements.md) §1:
- PhishSim (JSSCI 2025) — latency signal
- CyberSense AI (2024) — RL adaptive difficulty
- GPLADD (IEEE 2023) — attack-graph formalism
- Heiding (IEEE Access 2024) — LLM phishing threat
- RL Simulator (ACSAC 2023) — gamification

## Slide 5 — Contribution 1: Chain DSL + State Machine (4:00)

- JSON DSL with validator: single entry, no cycles, hash-on-
  capture invariant.
- Per-victim state machine in `chain_states` table.
- Context-aware training by terminal step (3 variants).

## Slide 6 — Contribution 2: Risk & ADE (5:30)

- BRS 2.0 — fast-click + MITRE diversity signals (PhishSim).
- Adaptive Difficulty Engine — declarative policy, auditable
  decision receipt.
- Live demo: `/thesis` dashboard (if time).

## Slide 7 — Contribution 3: Research Platform (7:00)

- A/B framework with Welch + chi-square, computed from raw
  events (no gonum dep).
- ATT&CK Navigator layer export.
- Realism scorer + feedback loop.
- Replay harness for sensitivity analysis.

## Slide 8 — Ethics & Consent (8:30)

- Hash-on-capture: plaintext password never enters the DB.
- Consent gate: default `standard` blocks hard chains; `none`
  blocks everything; `high_risk` opt-in for sensitive content.
- GDPR purge endpoint: right to erasure leaves consent row at
  `none` so the deletion itself is auditable.

## Slide 9 — Evaluation Methodology (10:00)

- Pilot (n≈20) → main study (target n=100/arm).
- Welch's t-test on quiz score, 2-prop z on repeat-click rate,
  chi-square on terminal-step distribution.
- Replay harness provides sensitivity analysis against
  different fleet characteristics.

## Slide 10 — Results (11:30)

- Benchmarks: every scorer < 20 µs
  ([`enhancements.md`](enhancements.md) §5.1).
- Pilot funnel + quiz retention numbers (fill in from latest
  pilot).
- One Navigator heat-map screenshot.

## Slide 11 — Threats to Validity (13:00)

- Internal: selection bias (opt-out), novelty effect.
- External: single institution, single language family.
- Construct: quiz score as proxy for behaviour.
- Mitigations already in place (consent, replay sensitivity).

## Slide 12 — Future Work & Q&A (14:00)

- Branching v2 DSL.
- Cross-channel orchestration.
- Per-cohort policy learning (replace hand-authored rules).

---

## Likely Committee Questions

1. *How do you know BRS 2.0 is better than the baseline?*
   → Reply with sensitivity curve from replay harness; show
   that the fast-click + MITRE signals move ranking in the way
   PhishSim predicts.
2. *Isn't the realism scorer just rediscovering the prior
   table?*
   → Yes — that's the point. The prior table is a published
   artifact; the scorer is the mechanism by which the LLM is
   held to it. Point at the 13-row table in
   `models/attack_prior.go`.
3. *Why not reuse an existing stats library?*
   → Dependency surface for a thesis prototype matters. Welch
   + chi-square + p-value plumbing is < 200 lines and fully
   covered by unit tests.
4. *Did any participant withdraw consent?*
   → Yes/no from pilot run; explain the GDPR purge path.
5. *Is this safe to deploy?*
   → Hash-on-capture, admin TLS separation, no plaintext
   password ever persisted; the chain DSL validator rejects
   any chain that tries to capture a password without
   hashing.
