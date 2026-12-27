# Chapter 2 — Related Work (บทที่ 2 ทบทวนวรรณกรรม)

> *This chapter reviews defensive-security literature. Where
> offensive tooling is referenced, it is cited for the single
> purpose of characterising the threat class that the training
> platform of this thesis is designed to prepare learners against.*

This chapter positions the thesis against five bodies of related
work: (§2.1) open-source phishing-simulation platforms and the
state model they share, (§2.2) the NIST Phish Scale and the
difficulty-rating tradition it continues, (§2.3) the modern
credential-theft toolkit literature that motivates a multi-step
state model, (§2.4) empirical work on training effectiveness and
retention, and (§2.5) DSL precedents for modelling attack chains.
A final subsection (§2.6) summarises the research-platform anchors
that the twenty-one enhancements in Chapter 4 build upon.

## 2.1 Open-Source Phishing-Simulation Platforms

Three open-source platforms are widely deployed for internal
awareness exercises: **Gophish** [@Gophish], **King Phisher**, and
the social-engineering modules of the Social-Engineer Toolkit
(SET). They share a common data model, inherited from the mail-log
paradigm: each simulated target has a single *Result* row whose
`Status` field advances through a terminal set of states —
scheduled, sent, opened, clicked, submitted, reported. The state
machine is monotonic and total, and the cardinality of the state
space is five or six depending on the tool.

Table 2.1 lays out the model.

| Tool | State field | State cardinality | Multi-step support |
|---|---|---|---|
| Gophish | `Result.Status` | 5 terminal states | None |
| King Phisher | `Campaign.State` / per-visitor flag | 4 states | None |
| SET (credential-harvester module) | log entry per request | N/A — logs only | None |

The design consequence is uniform across the three: the platforms
cannot distinguish between a learner who stopped at step *k* and a
learner who stopped at step *k+1* of a multi-step interaction, and
they cannot select training content on that basis. This is the
gap the present thesis addresses. The thesis preserves the five
terminal states of Gophish — Chapter 3 §3.7 and Chapter 4 §4.6
document the mirror table that carries the chain's terminal step
back into the baseline `Status` field in lockstep, so that existing
Gophish dashboards and exports continue to work unchanged.

## 2.2 The NIST Phish Scale

The NIST Phish Scale [@SteevesGreeneTheofanos2020] rates the
difficulty of a phishing message along two dimensions — number of
cues (visual, grammatical, contextual) and premise alignment with
the recipient's work context — and maps the pair to a five-tier
difficulty rating. The Scale was developed to let awareness teams
set expectations for click-through rates before an exercise is
run; a high click-through rate on a high-difficulty message is
less diagnostic than the same rate on a low-difficulty one.

Steves et al. frame the Scale as a *per-message* instrument. The
present thesis extends the Scale's per-dimension cue inventory to a
*per-step* rating, on the premise that each step of a multi-step
chain presents its own cues and admits its own ratable difficulty.
Chapter 3 §3.5 and Chapter 4 §4.4 document the extension and its
automator; Chapter 5 §5.3 uses the extension to compute the
reference distribution against which RQ2 is tested.

The Scale's construct validity has been assessed in follow-up work
and in sector-specific deployments; this thesis assumes the Scale
as a validated instrument, extends it to per-step rating, and
reports the correlation between the extended ratings and the
observed drop-off distribution as Chapter 5's RQ2 result.

## 2.3 Modern Credential-Theft Toolkit Literature

The academic survey of Kuppusamy et al. [@KuppusamyEtAl2024] and the
industry documentation of Microsoft Threat
Intelligence [@MicrosoftAiTM2022] converge on a characterisation
that is important for the design of a training platform: credential
collection in 2022-and-after proceeds through a sequence of steps
rather than a single form submission.

The toolkit class discussed in the survey — of which the examples
cited in the academic
literature [@EvilginxEvilnginx2024; @ModlishkaWojtczukDrunker2019]
are representative — operates by interposing a transparent reverse
proxy between the target and the legitimate identity provider.
The target completes every factor the identity provider demands,
including a one-time password or a push notification, against the
real identity provider through the proxy, and the proxy keeps the
resulting session artefact. From the training-measurement
perspective, two aspects matter:

1. **The number of decision points per campaign is greater than one.**
   The learner is given multiple opportunities to notice something
   is wrong. A platform that records only the outcome of the first
   decision cannot localise where the learner failed to notice, and
   cannot therefore target training content at that step.
2. **The signals that distinguish a legitimate interaction from a
   simulated one differ per step.** The signals available at a
   credential form (the URL bar, the TLS certificate, the visual
   chrome) are not the same as the signals available at a push
   notification (the originating application, the geographic hint
   the identity provider may display). Per-step training is
   therefore not a cosmetic matter — it is required if the training
   content is to match the signals the learner will actually see.

The thesis's chain DSL models these decision points as explicit,
addressable steps. It does not reimplement the reverse-proxy
mechanics of the toolkits cited above; the thesis's steps run
against the institution's own training endpoints with authentic
consent, and the ethics regime in §3.6 forbids the storage of any
captured plaintext. The thesis's role vis-à-vis these toolkits is
to let a trainer *prepare* learners for the decision points the
toolkits present, not to reproduce the toolkits.

## 2.4 Training Effectiveness and Retention

The usable-security literature has repeatedly reported that
single-point measurements of click-through rate overstate the
effectiveness of awareness training in the medium term. Reinheimer
et al. [@ReinheimerAldagStoeckSouvatzisGuentherKarlBundelHofmannerSchmidt2020]
show that the improvement observed immediately after an awareness
intervention fades over a four-month horizon, with the strongest
decay in the first two months. Jampen et al. [@JampenGurMeierPerrig2020]
critique the click-only metric on construct-validity grounds, noting
that a learner who did not click on one particular message has not
necessarily internalised a general rule. Lastdrager et
al. [@LastdragerGallardoHartogJunger2017] assess retention in a
younger population and corroborate the two-month decay profile.

Two design consequences follow for this thesis.

First, the evaluation protocol in Chapter 5 §5.2 does not report a
single post-exercise click-through rate as the primary outcome.
The primary outcome is the *change* in click-through rate between
the enrolment exercise and a six-week follow-up exercise, drawn
from the same chain family but with a different pretext. The
six-week horizon is a compromise between the two-month decay
reported in [@ReinheimerAldagStoeckSouvatzisGuentherKarlBundelHofmannerSchmidt2020]
and the academic calendar of the pilot cohort (see §5.1).

Second, the training content catalogue described in Chapter 4 §4.5
is organised by step and by the cue the step emphasises, so that a
learner's follow-up content can target a specific signal rather
than deliver a generic refresher. The catalogue admits spaced
repetition over a 1 / 7 / 21 / 90 day schedule, which Chapter 4
§4.14 justifies with reference
to [@NIST80050] and the retention curve in
[@ReinheimerAldagStoeckSouvatzisGuentherKarlBundelHofmannerSchmidt2020].

## 2.5 DSL Approaches to Attack Modelling

Two bodies of work precede the present thesis in using a DSL to
model attack chains.

**MITRE CALDERA** [@CalderaMITRE] expresses adversary emulation as a
graph of abilities keyed to the ATT&CK matrix, executed by an
agent on an operator's own infrastructure. The graph is executable
and the node vocabulary is open — an operator can define new
abilities that invoke arbitrary payloads. The design target is a
red-team practitioner who wants to reproduce an observed campaign
inside their own range.

**GPLADD** [@GPLADD_IEEE_2023] formalises attack graphs with a prior
likelihood over transitions, aimed at defender decision support
during triage.

The present thesis's DSL differs from both along four axes.

| Axis | CALDERA | GPLADD | This thesis |
|---|---|---|---|
| Target user | Red-team operator | Defender / triage | Awareness trainer |
| Node vocabulary | Open (plugin ability) | Open (any technique node) | Closed (5 step kinds) |
| Execution target | Operator's range | Not executable | Learner against training endpoints |
| Ethics invariant | None at the DSL level | N/A | Hash-on-capture enforced by validator |

The closed vocabulary is central to the thesis's position. An
awareness trainer is not a red-team practitioner; they do not need
the expressive power to invent new step kinds, and admitting that
power widens the attack surface of the training platform. The
closed vocabulary also lets the validator enforce the hash-on-
capture ethics invariant syntactically — a step kind that captures
input *must* declare its capture field and its hash algorithm, and
no step can capture input without passing the validator (§3.3,
§4.2).

## 2.6 Research-Platform Anchors

The twenty-one enhancements that Chapter 4 documents each cite one
or more research anchors, listed here as a single catalogue for
cross-reference:

- **BRS 2.0 (per-step risk scoring).** [@PhishSimJSSCI2025] — the
  click-latency-sensitive risk model this thesis adapts to a
  per-step setting.
- **Adaptive Difficulty Engine (ADE).** [@CyberSenseAI2024] —
  motivates the per-learner difficulty selection; the thesis
  replaces the opaque RL policy with a declarative, inspectable
  rule set and preserves the receipt-of-match for audit.
- **Realism scorer.** [@GPLADD_IEEE_2023] — the prior-likelihood
  formalism this thesis extends to a per-transition scoring
  function over a chain's observed traversal distribution.
- **LLM-generated pretext credibility.** [@HeidingIEEEAccess2024]
  — justifies the second-pass credibility scorer that gates
  admin sign-off on an AI-drafted pretext, before any learner is
  exposed.
- **Badges and streaks.** [@RLSimulatorACSAC2023] — the
  gamification feedback layer; the thesis adapts the badge
  taxonomy to a per-step reporting ledger.
- **MITRE Navigator export.** [@MITRENavigator] — the v4.5 layer
  JSON format emitted by the coverage exporter in Chapter 4 §4.6.
- **D3FEND coverage profile.** [@MITREd3fend] — the defender-side
  technique catalogue against which the thesis's chains are
  calibrated for coverage.
- **Consent and erasure.** [@GDPR_Article7; @GDPR_Article17;
  @ThaiPDPA] — the regulatory anchors for the ethics regime.
- **Mastery as a training outcome.** [@NIST80050] — the
  retention-first framing that justifies spaced repetition.
- **Second-factor categories.** [@NIST80063B] — the taxonomy used
  by the `otp_submitted` step kind and the training content that
  teaches the signals for each category.

Chapter 4 cites each anchor in context, Chapter 5 picks up
[@SteevesGreeneTheofanos2020] for RQ2, and Chapter 6 revisits
[@KuppusamyEtAl2024; @MicrosoftAiTM2022] for the impact framing.
