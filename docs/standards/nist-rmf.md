# NIST Risk Management Framework (SP 800-37 Rev. 2)
The seven RMF steps, from Prepare to Monitor, applied to the site · Self-assessment · December 1, 2026

## About this document
This is a quick self-assessment written by Michael Cunningham. The Risk Management Framework is the process US federal agencies use to secure a system and authorize it to operate, built around the SP 800-53 controls. It is not the NIST AI RMF, which is covered in its own write-up. A demonstration site is never formally authorized, so this shows how each step maps to what the site actually does and where a federal assessor would want more.

## The seven steps
### Prepare
**Status: Partly met**
The essentials are in place: one accountable owner, stated risk tolerances (zero tolerance for card exposure or AI-initiated money movement, hard spending caps) and a documented system. A federal agency would also assign separate roles such as a risk executive, an authorizing official and an assessor.
Evidence: `README.md`, `policies/ai-assistant-policy.md`, `app/config.py`.

### Categorize
**Status: Met**
The system and its data are described and their impact judged: the data is fictional, so the confidentiality impact of a breach is low, while integrity and availability matter more because the site is a public showcase. The boundary is one server, one database and three named vendors.
Evidence: `deploy/README.md`, `db/schema.sql`, `site/about.html`.

### Select
**Status: Met**
Controls are selected and tailored from the SP 800-53 families, with the reasons recorded: personnel, media and physical controls are scoped out or inherited from Google Cloud, and the AI-specific risks add controls the catalog does not name.
Evidence: `docs/standards/nist-sp-800-53.md`, `docs/standards/owasp-llm-top-10.md`.

### Implement
**Status: Met**
Controls are built into code and configuration rather than left to people, and each is documented next to the code that enforces it.
Evidence: `app/guardrails.py`, `db/roles.sql`, `deploy/apache-hardening.conf`.

### Assess
**Status: Partly met**
Controls are tested by more than 110 automated tests, by on-demand attack runs and by independent scanners. A federal assessment would use an independent assessor and a formal security assessment report.
Evidence: `tests/`, `app/cipher/detect.py`, `docs/scans/`.

### Authorize
**Status: Partly met**
The owner accepts the residual risks, which are stated openly in the write-ups. There is no separate authorizing official and no formal authorization to operate or plan of action and milestones.
Evidence: `docs/standards/`.

### Monitor
**Status: Met**
Continuous monitoring is built in: real-time alerts, a nightly security report, automatic patching and scanning of every change.
Evidence: `app/alerts.py`, `app/report.py`, `deploy/auto-maintenance.sh`.
