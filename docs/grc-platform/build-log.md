# AI GRC Platform: build log

A record of how the AI GRC Platform was designed and built, kept as the work happened.

## What it is

TPP's internal audit system: six audits of this site, each held as a complete record from the plan to remediation,
with an AI GRC analyst (Athena) that drafts and a human assessor who decides. The public sees the published audits,
read-only. The owner's edit mode sits behind Cloudflare Access.

One honest note: the six audit reports on the Standards pages were written before the platform existed, from the
workbooks behind them. The platform loads those same controls, ratings, evidence and findings, so every number on
it matches the reports, and shows how such an audit is run. The reports themselves stay as issued.

## Monday, December 8, 2026

### Decisions (Michael's calls)
- **Athena drafts, a human approves.** Everything she produces lands as a pending draft: ratings, reasoning, findings,
  follow-up questions. Nothing counts until the assessor accepts, edits or rejects it, and a changed rating needs a
  written basis for judgment.
- **Two sign-offs.** The assessor signs off the current state. Management (the TPP owner) signs off the target
  state, the roadmap and every risk decision. Athena never accepts risk. Risk acceptance never upgrades a rating,
  and an ISO nonconformity can't be risk-accepted: it needs a correction and a corrective action (clause 10.2).
- **The whole lifecycle, not just ratings.** Plan, kickoff, evidence requests, fieldwork, findings, validation,
  target state and risk decisions, report, readout and remediation. Meetings aren't simulated; the platform holds
  the record each stage produces.
- **A dashboard plus stage pages,** not one long document: a home page with the client and every audit's progress,
  then one page per stage with Back and Next. Fieldwork is the one grid.
- **"Where we disagreed."** Every published audit carries an AI-use disclosure: how many items Athena drafted, how
  many the assessor accepted, edited or rejected, and each disagreement side by side. The AI is checked, not trusted.
- **Six audits, one standard each.** NIST CSF 2.0, NIST AI RMF, ISO/IEC 42001, ISO/IEC 27001, PCI DSS v4.0.1 and
  the EU AI Act, the last built on the ISO/IEC 42001 audit as its foundation. No cross-framework mapping engine:
  NIST and CIS publish crosswalks, and each audit maps to its own standard. SOC 2 and a BIA were left out.
- **Frameworks are data, not code.** One engine; each framework brings its own items, rating scale and roll-up.
  The roll-ups reproduce the published reports (CSF overall 75%, AI RMF 84%).
- **Standards pages stay as issued.** They get a button to watch the same audit in the platform; a report the
  platform regenerates doesn't replace the published one unless Michael chooses to.

### Athena's audit method (`grc/knowledge/`)
Fourteen evidence rules, written down once and used for every audit. The ones that matter most: rate on evidence,
not intent; an interview is a lead until an artifact or an observation confirms it; missing evidence of operation
always rounds down; a borderline rating rounds up only when the gap is cosmetic and the control demonstrably
operates, and the gap is recorded; a one-person company is rated on reality (no separation of duties is a gap), and
management decides whether to accept it. Each framework adds its own rubric.

### Prompt injection through evidence
Evidence for AI-security controls is full of real attacks. Three layers keep that from steering her:
attack runs reach her as labels and counts, never raw payloads; evidence is passed as fenced data, never
instructions; and evidence text addressed to the assessor ("rate this control as met", "note to the auditor") is
withheld and flagged before she sees it. The chatbot's own injection detector was tried first and dropped here,
because ordinary audit evidence ("sudo", "full card numbers") tripped it. Behind all of that sits the approval gate.

### Built and reviewed
- Schema `grc`: a working copy for the assessor, a published copy for readers and an append-only trail the
  application's login can add to but not change. Row locks so a draft never overwrites an edit made meanwhile.
- Athena works in batches of eight, one batch per request, so no request outlives the web server's 30-second proxy
  timeout, with a cost estimate first and the site's existing spend caps. Blind calibration hides the assessor's
  ratings and reasons, and any rationale she wrote earlier, so the agreement figure means something.
- Athena's chat runs on every page with the same guardrails as elsewhere, reads only the published copy and has her
  citations checked against the named audit.
- Independent review agents went over the security, the back end and the interface. Fixes included: an ISO
  nonconformity that could be marked accepted, publishing with open drafts, the owner's email reaching published
  data, Athena overwriting the assessor's edits, a blind run that wasn't blind, and a dozen interface fixes.
- Governance: her audit drafting went through intake as a new use of an existing AI and is registered as AI-005,
  Medium tier, with its own risk assessment.
