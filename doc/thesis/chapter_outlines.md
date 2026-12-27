# Thesis Chapter Outlines — Multi-Step Attack Chain on GishFlow

> Week 6 of the implementation plan. Use this as the skeleton of
> the thesis document. Each heading maps to roughly one section
> of the final write-up. Where a bullet already has text in this
> repository (e.g. the design doc, the pilot runbook), link to it
> rather than copying — so the thesis and the code cannot drift
> apart silently.

---

## Chapter 1 — Introduction (บทที่ 1 บทนำ)

- 1.1 Background: credential phishing in 2024–2026, AiTM toolkits
  (Evilginx, Modlishka), Thai higher-education context.
- 1.2 Motivation: existing simulation tools model a single step; real
  attacks are multi-step. Point back to
  [`multistep-chain-design.md`](multistep-chain-design.md) §1.
- 1.3 Research questions (verbatim from design doc §2):
  - **RQ1** — learning-retention comparison, control vs treatment.
  - **RQ2** — drop-off localisation vs Phish Scale prediction.
- 1.4 Contributions (design doc §3), summarised as three bullets:
  - the DSL + validator,
  - the state-machine runtime + context-aware training,
  - the empirical evaluation on a Thai university cohort.
- 1.5 Scope and non-goals (design doc §4).
- 1.6 Thesis structure — one paragraph pointing forward.

## Chapter 2 — Related Work (บทที่ 2 ทบทวนวรรณกรรม)

- 2.1 Open-source phishing simulation: Gophish (Wright, 2016), King
  Phisher, Social-Engineer Toolkit. Table comparing their state models.
- 2.2 NIST Phish Scale and its predecessors (Steves et al., 2020).
- 2.3 Modern credential theft: AiTM toolkits, cookie theft,
  session hijacking (Kuppusamy et al., 2024; Microsoft Threat
  Intelligence advisories 2022–2025).
- 2.4 Security awareness evaluation: measuring click rates vs
  measuring retention; critique of self-reported outcomes
  (Reinheimer et al., SOUPS 2020; Jampen et al., 2020).
- 2.5 DSL approaches to attack modelling: MITRE ATT&CK Mapping,
  Caldera chain graphs — what they do that is reusable, what they
  don't do that this work does.

## Chapter 3 — Design (บทที่ 3 การออกแบบระบบ)

- 3.1 Problem statement (lift from design doc §1).
- 3.2 Requirements:
  - **Functional** — express a chain, advance a victim, record
    drop-off, choose training by terminal step.
  - **Non-functional** — legacy compatibility, ethics invariant
    on secret capture, reproducibility across builds.
- 3.3 DSL grammar and semantics — design doc §5 verbatim with
  the running example (credential-otp) annotated.
- 3.4 State machine (design doc §5.3). Figure: the chain-state
  lifecycle UML.
- 3.5 Integration surfaces (design doc §6). Figure: the sequence
  diagram where a victim interacts with the chain and the Result
  table mirror advances in lockstep.
- 3.6 Ethics regime (design doc §9).

> **Chapter 4 companion:** 21 research-platform enhancements built
> on top of the base chain engine are documented separately in
> [`enhancements.md`](enhancements.md). Lift its Section 1 (summary
> table), Section 5.1 (benchmarks), and Section 6 (evaluation
> protocol) into the final write-up.

## Chapter 4 — Implementation (บทที่ 4 การพัฒนาระบบ)

- 4.1 Platform overview and baseline: GishFlow fork of Gophish
  at commit X, five channels (Email/SMS/LINE/QR/Teams if added),
  AI pretext generator.
- 4.2 Build-system upgrade (Go 1.15.2 → 1.21). Reference the
  branch `stability/go-upgrade` for the diff.
- 4.3 DSL parser and validator. Point at the Week 1 artefacts:
  [`models/attack_chain.go`](../../models/attack_chain.go),
  [`chains/examples/credential-otp.yaml`](../../chains/examples/credential-otp.yaml),
  and the 17-test suite in `models/attack_chain_test.go`. Explain
  the hash_on_capture ethics invariant, the DAG acyclic rule, and
  the single-entry rule.
- 4.4 State-machine runtime. Point at
  [`models/chain_state.go`](../../models/chain_state.go). Explain
  Advance() invariants (monotonic, idempotent, hash before persist).
- 4.5 Chain registry and legacy adapter — point at
  [`models/chain_registry.go`](../../models/chain_registry.go) and
  [`controllers/chain_phish.go`](../../controllers/chain_phish.go).
- 4.6 Context-aware training. Three variants in
  `templates/chain/train_*.html`. Reproduce the "clicked only" page
  as a figure.
- 4.7 Analytics. Point at
  [`controllers/api/chain.go`](../../controllers/api/chain.go)
  and the chain_funnel endpoint. Example response.
- 4.8 Research tooling —
  [`scripts/assign_arms.py`](../../scripts/assign_arms.py),
  [`scripts/export_chain_funnel.py`](../../scripts/export_chain_funnel.py),
  [`scripts/analyze_chain.py`](../../scripts/analyze_chain.py).
  Mention that the analyzer runs without SciPy for reproducibility
  on any Python 3.9+ install, and defers to SciPy when present for
  the reference p-values used in Chapter 5.
- 4.9 Testing strategy — CI matrix on Go 1.21/1.22/1.23, unit
  tests + template-render tests, runbook for the pilot.

## Chapter 5 — Evaluation (บทที่ 5 การประเมินผล)

- 5.1 Experimental design.
  - Between-subjects, two arms (control = legacy funnel, treatment
    = credential-otp chain).
  - Participants, inclusion criteria, assignment procedure (point
    at `scripts/assign_arms.py` with the recorded `--seed`).
  - Instruments: 2-week follow-up quiz (10 items, 5 pretext-spotting +
    5 MFA/habit items).
- 5.2 Pilot results (n≈20). Report the funnel, the quiz score and
  qualitative notes from the debrief; use these to justify any
  changes made before the main study.
- 5.3 Main-study results (target n=100 per arm).
  - 5.3.1 **RQ1** — Welch's t-test on quiz score at 2 weeks; 2-prop
    z on 30-day repeat-click rate; report Cohen's d.
  - 5.3.2 **RQ2** — Chi-square of terminal step distribution against
    the Phish Scale predicted distribution; forest plot of drop-off
    probabilities with 95% CIs.
  - 5.3.3 Secondary analyses: time-to-fail, LINE vs Email terminal-
    step profile, department-level variance.
- 5.4 Qualitative themes from the training-page feedback form.
- 5.5 Threats to validity.
  - Internal — selection bias (opt-out of the course), novelty
    effect, researcher-is-also-recipient.
  - External — single institution, single language, single pretext
    family.
  - Construct — using quiz score as a proxy for behaviour change.
- 5.6 Ethics observations (what the IRB file looked like, any
  adverse events, how reporting to IT was handled).

## Chapter 6 — Discussion (บทที่ 6 อภิปรายผล)

- 6.1 Interpretation of RQ1: did multi-step improve retention? By
  how much, and for whom (break out by department / tenure)?
- 6.2 Interpretation of RQ2: did the drop-off cluster where the
  Phish Scale predicted? Which cells were off, and why?
- 6.3 Comparison with related work (Reinheimer, Jampen, Lastdrager
  et al.). Where does this paper land?
- 6.4 Practical implications for Thai higher-education security
  awareness programmes.
- 6.5 Limitations (summarising 5.5 in prose).
- 6.6 Future work:
  - Branching chains (v2 of the DSL).
  - Cross-channel orchestration (the alt thesis topic from the
    earlier design conversation).
  - FIDO2 / passkey deployment measurement as a follow-up study.

## Chapter 7 — Conclusion (บทที่ 7 บทสรุป)

- 7.1 Restate the contribution.
- 7.2 Summarise the quantitative result.
- 7.3 One-paragraph statement of what readers should take away.

---

## Appendices

- **A.** Full DSL grammar and JSON schema
  (reproduce `models/attack_chain.go` doc comments).
- **B.** Chain file: credential-otp.yaml.
- **C.** Email pretext template used in the evaluation.
- **D.** Training-page copy for each of the three variants.
- **E.** IRB application and approval letter.
- **F.** Analysis notebook output — full tables and figures.
- **G.** Reviewer comments and the changes made in response.

---

## Figures checklist

A thesis reads better when each chapter has at least one figure. Tick
these off as they are drawn:

- [ ] Fig 3.1 — DSL structure (steps, edges, teaching mapping).
- [ ] Fig 3.2 — ChainState lifecycle (UML state diagram).
- [ ] Fig 3.3 — Sequence diagram for a victim walking the chain.
- [ ] Fig 4.1 — Screenshot: admin UI campaign form with ChainId picker.
- [ ] Fig 4.2 — Screenshot: credential-otp login page.
- [ ] Fig 4.3 — Screenshot: train_gave_otp.html.
- [ ] Fig 5.1 — Funnel chart, both arms side by side.
- [ ] Fig 5.2 — Chi-square residuals heatmap (which cells drive the result).
- [ ] Fig 5.3 — Kaplan-Meier style survival curve of "still in chain"
      over time.
