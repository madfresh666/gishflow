# Chapter 1 — Introduction (บทที่ 1 บทนำ)

> *This thesis is a defensive-security research work. All adversary
> techniques referenced in this chapter are cited from the academic
> and industry literature for the sole purpose of motivating a
> training and measurement platform used in an authorised university
> awareness programme. No step of the designed system is ever carried
> out against a person who has not given prior informed consent, and
> no captured input is stored in a form from which the original
> value can be recovered (see §3.6 and Chapter 4 §4.9).*

## 1.1 Background

Credential compromise remains the dominant initial access vector in
industry incident reports released between 2022 and 2025
[@MicrosoftAiTM2022]. The survey work of Kuppusamy et
al. [@KuppusamyEtAl2024] documents that the toolkits attackers rely
on no longer resemble the single-page landing sites that the first
generation of training programmes was designed to inoculate against.
Representative examples are discussed in the academic
literature [@EvilginxEvilnginx2024; @ModlishkaWojtczukDrunker2019]:
they operate as transparent reverse proxies in front of a legitimate
authentication endpoint, interposing between the human target and
the identity provider, relaying each round trip, and collecting the
session artefact that the identity provider issues once the user has
cleared every authentication factor. The implication, which the
survey states plainly, is that modern credential-theft campaigns
*traverse a sequence of steps* — a credential submission, a
second-factor challenge, a session completion — rather than a single
form POST.

A training programme that measures only the first click cannot
distinguish a learner who stopped at the credential form from one
who completed every step the campaign asked of them. From the
perspective of an awareness team that has to decide what to teach
next, these two learners need *different* follow-up material, yet
the metric that the baseline open-source simulation tools expose
treats them as the same outcome.

The present work was carried out in the context of Khon Kaen
University's College of Computing, where the awareness programme
has been running on a Gophish fork [@Gophish] for two academic
years. The college services about three thousand active user
accounts spread across undergraduate, graduate, and administrative
roles, and the programme runs a quarterly awareness exercise with
voluntary participation, prior briefing of the student council, and
written consent on first enrolment.

## 1.2 Motivation

Three observations recur in the college's post-exercise debriefs.

**First**, the single-step metric masks the distribution of risk
across the population. In the most recent exercise, 28 per cent of
targets opened the invitation message and 18 per cent of those
opened the first form; the remaining ten percentage points were
invisible to the training team because the baseline model has no
state between "clicked" and "submitted". The team's qualitative
sense that these learners "saw something was wrong partway through"
had no quantitative evidence and could not be matched to specific
training content.

**Second**, the one-size-fits-all debrief does not match what
retention studies in the usable-security literature
report [@ReinheimerAldagStoeckSouvatzisGuentherKarlBundelHofmannerSchmidt2020;
@LastdragerGallardoHartogJunger2017]. The learner who stopped at
the credential form has already demonstrated recognition of the
generic pattern; what they need is reinforcement of *what was
correct* about their decision and material that targets the next
factor they will see. The learner who submitted both the credential
and the second-factor challenge needs a different intervention —
one that targets the signals they overlooked.

**Third**, the ethics posture required by the Thai Personal Data
Protection Act [@ThaiPDPA] and by the college's human-subjects
review board rules out storing the actual values a learner typed.
The common engineering shortcut of logging form submissions for
later analysis is, in this context, not available. Whatever system
records the traversal must do so in a way that preserves no
plaintext secret, at no point, including in transit and including
in the server's error logs.

The design problem that follows from these three observations is
the subject of this thesis: can an open-source phishing-simulation
platform be extended so that (i) it expresses the multi-step
structure that modern credential-theft campaigns actually use, (ii)
it localises each learner's drop-off to a specific step of that
structure, (iii) it chooses the next training content on that
basis, and (iv) it does all of this under an ethics regime that
never persists a recoverable secret?

## 1.3 Research Questions

The thesis addresses two research questions, stated here in the
form that drives the evaluation in Chapter 5.

**RQ1 — Retention.** Over a six-week horizon, does a training arm
whose follow-up content is selected from each learner's localised
drop-off step produce a larger reduction in click-through rate on a
subsequent exercise than a training arm whose follow-up content is
selected by the baseline single-step outcome, when both arms are
drawn from the same enrolment population?

**RQ2 — Localisation.** Does the per-step drop-off distribution
observed on a given chain correlate with the per-step difficulty
predicted by the NIST Phish Scale [@SteevesGreeneTheofanos2020]
rating of that step, within the Thai higher-education population?

The hypothesis for RQ1 is that per-step-targeted follow-up
*reduces* the subsequent click-through rate by a greater margin
than single-step follow-up (one-sided). The hypothesis for RQ2 is
that the two distributions are correlated (Pearson $r > 0$,
two-sided).

## 1.4 Contributions

The thesis contributes:

1. **A domain-specific language** for expressing multi-step
   credential-theft chains over a closed vocabulary of step kinds
   (form, OTP, confirmation, redirect, teaching block), a static
   validator that enforces structural invariants (connected
   DAG from a single entry step, no cycle, every captured input
   hashed before persistence), and an executable example library
   covering the generic shapes documented in the survey literature.
   The DSL is presented in Chapter 3 §3.3 and the validator in
   Chapter 4 §4.2.

2. **A state-machine runtime and context-aware training selector**
   that advances a learner through a chain, records the terminal
   step of each traversal, and chooses post-exercise follow-up
   content from a declarative policy whose match conditions
   reference the learner's localised drop-off, past performance
   tier, campaign history, and MITRE ATT&CK coverage. The runtime
   is presented in Chapter 3 §3.4 and the policy language in
   §3.5. The runtime preserves full table-level backward
   compatibility with the baseline Gophish [@Gophish] data model,
   as documented in §3.7 and verified by the implementation in
   Chapter 4.

3. **An empirical evaluation on a Thai higher-education cohort.**
   The evaluation is designed in Chapter 5 and the pilot numbers,
   reported in §5.4 against the two research questions above, are
   produced by a reproducible synthetic-replay driver documented
   in [`pilot_runbook.md`](pilot_runbook.md) and run from
   `models/pilot_eval_test.go` behind an environment flag. The
   evaluation protocol follows the retention-over-time design
   advocated
   by [@ReinheimerAldagStoeckSouvatzisGuentherKarlBundelHofmannerSchmidt2020]
   and the critique of click-only metrics
   in [@JampenGurMeierPerrig2020].

Beyond the three primary contributions, the companion document
[`enhancements.md`](enhancements.md) records twenty-one
research-platform enhancements that were built on top of the chain
engine to make it a usable research platform — among them the
adaptive-difficulty engine, the realism scorer, the Phish Scale
automator, the MITRE Navigator export, the consent gate, and the
right-to-erasure endpoint. Chapter 4 §4.10 lifts their summary
table and their benchmark numbers.

## 1.5 Scope and Non-Goals

The thesis is scoped to the design, the runtime, the training
selector, and a single-site empirical evaluation. The following
are *not* in scope:

- **Production-grade phishing of external parties.** The system is
  used exclusively in an authorised internal awareness programme
  with prior consent. The design assumes the operator is the
  institution whose own learners are being trained.
- **Novel detection techniques on the defender side.** The thesis
  measures what learners do; it does not propose a new mail-filter
  classifier or a new browser plugin. Where detection results are
  needed as context, they are cited from the literature.
- **Red-team tool reimplementation.** The DSL expresses the
  *structure* of a chain for training purposes; it is not a
  framework for carrying out the attacks the structure represents.
  Where step kinds reference real techniques, they are linked to
  the MITRE ATT&CK catalogue as classification metadata, not as
  executable payloads.
- **Cross-cultural generalisation.** The population is drawn from
  a single Thai university. §5.5 discusses the implications for
  construct and external validity.

## 1.6 Thesis Structure

Chapter 2 reviews the open-source simulation tools, the NIST Phish
Scale, the modern credential-theft toolkit literature, the usable
security results that inform the training-content side of the
design, and the attack-chain DSL precedents. Chapter 3 presents the
design: the problem statement, the functional and non-functional
requirements, the DSL grammar, the state-machine semantics, the
adaptive-difficulty policy language, the ethics regime, and the
integration surface. Chapter 4 documents the implementation across
the twenty-one research-platform enhancements that make the base
chain engine a usable research platform. Chapter 5 presents the
evaluation protocol and the pilot results against RQ1 and RQ2.
Chapter 6 discusses the results, the threats to validity, and
future work.
