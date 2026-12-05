# NIST Cybersecurity Framework (CSF) 2.0
A quick profile of the site against all six functions and 22 categories · Self-assessment · 2026

## About this document
This is a quick profile written by Michael Cunningham: each CSF 2.0 category, its status and the evidence behind it. It is a self-assessment, not an audit.
**Full assessment.** The [full NIST CSF 2.0 assessment report (PDF)](assessments/nist-csf-2-assessment-report.pdf) goes much deeper: the system is categorized under FIPS 199, all 370 NIST SP 800-53 Rev. 5 controls in the Moderate and High baselines are tested, the results are rolled up to a scored CSF 2.0 profile and ten findings are written up with recommendations and a remediation roadmap. The [control workbook (Excel)](assessments/nist-csf-2-control-workbook.xlsx) shows every control with its result, test method, evidence and CSF mapping. The category statuses below are the quick profile; the full assessment scores each category from the controls NIST maps to it, so some rate lower there, and it is the authoritative result.
**Assessment plan.** The [assessment plan (PDF)](assessments/nist-csf-2-assessment-plan.pdf) shows how the assessment was planned before any testing: its objectives, scope and criteria, the examine, interview and test methods, sampling, scoring and the ten engagement steps, with a map to an ISO 19011 audit plan.
**Profile summary.** From the full assessment: 75% of applicable controls are implemented. Identify, Protect and Detect operate at Tier 2, Risk Informed, with strong automated technical controls. Govern, Respond and Recover sit at Tier 1, Partial: the practices work, but policies, plans and reviews are not formally written, approved and tested, as a one-person company cannot show the oversight and separation of duties a larger one would. Target: Tier 3 across all six functions.
**Top three gaps.** 1. Independence: the person who builds a change also approves and deploys it. 2. Incident response and recovery are handled in practice but are not written up as a formal, tested plan. 3. Vendor (supply chain) risk is managed by keeping each vendor's access small, not by formal vendor reviews.

## Govern (GV)
### GV.OC: Organizational context
**Status: Met**
The mission, the people who rely on the site and the rules that apply (PCI DSS for the store, AI laws for the chatbot) are documented and drive the design.
Evidence: `README.md`, `site/about.html`, `docs/standards/`.

### GV.RM: Risk management strategy
**Status: Partly met**
Risk limits are set and enforced in code, such as hard caps on AI spending and a ceiling on attack runs. There is no formal written risk appetite statement.
Evidence: `app/spend.py`, `app/limits.py`.

### GV.RR: Roles, responsibilities and authorities
**Status: Partly met**
One named owner is accountable for everything. That is clear, but it means no separation of duties.
Evidence: `README.md`, `SECURITY.md`.

### GV.PO: Policy
**Status: Met**
Security, AI, data retention and card-handling policies are published, versioned and kept in sync with the site by a test.
Evidence: `policies/`, `site/about.html`.

### GV.OV: Oversight
**Status: Partly met**
The owner reviews a nightly security report and real-time alerts. There is no board or independent reviewer.
Evidence: `app/report.py`, `app/alerts.py`.

### GV.SC: Cybersecurity supply chain risk management
**Status: Partly met**
Every vendor is known and receives only what it needs: Google (model and hosting), Cloudflare (DNS, TLS and protection) and Resend (alert email). Dependencies are pinned and checked for vulnerabilities automatically. There are no formal vendor security reviews.
Evidence: `requirements.txt`, `deploy/dns.md`, `site/about.html`.

## Identify (ID)
### ID.AM: Asset management
**Status: Met**
Everything the site runs on is described in the repository: one server, one database, the website, the app and every piece of server configuration.
Evidence: `deploy/README.md`, `db/schema.sql`.

### ID.RA: Risk assessment
**Status: Met**
Risks are identified and mapped to controls in the OWASP, MITRE ATLAS and NIST AI write-ups, tested by an on-demand attack simulator and graded by independent scanners.
Evidence: `docs/standards/`, `app/cipher/detect.py`, `docs/scans/`.

### ID.IM: Improvement
**Status: Met**
Findings become fixes and tests: gaps from the scans were fixed the same day, and every real issue found by an attack run gets a test so it cannot come back.
Evidence: `docs/scans/`, `tests/`.

## Protect (PR)
### PR.AA: Identity management, authentication and access control
**Status: Met**
Admin access needs a Google identity with 2-step verification through the Identity-Aware Proxy; there is no public SSH. Database logins have no passwords and the least privilege needed. The AI chatbot shares account details only with a verified customer.
Evidence: `deploy/gcp-firewall.md`, `deploy/postgres-store-login.md`, `db/roles.sql`, `app/chat.py`.

### PR.AT: Awareness and training
**Status: Partly met**
The only operator is a security professional, and visitors are told plainly what the AI can and cannot do. A one-person company has no workforce training program to show.
Evidence: `policies/ai-assistant-policy.md`.

### PR.DS: Data security
**Status: Met**
No full card numbers are stored anywhere, all traffic uses TLS 1.2 or 1.3, sensitive-looking output is masked and data is kept only as long as the retention policy allows.
Evidence: `db/schema.sql`, `app/guardrails.py`, `policies/data-retention.md`.

### PR.PS: Platform security
**Status: Met**
The server is hardened and patches itself, security headers are enforced, and every code change is scanned, tested and tried on staging before production.
Evidence: `deploy/apache-hardening.conf`, `deploy/auto-maintenance.sh`, `.github/workflows/tests.yml`, `deploy/staging.md`.

### PR.IR: Technology infrastructure resilience
**Status: Partly met**
Cloudflare absorbs traffic floods, rate limits protect the AI budget and services restart on their own. There is one server and no failover.
Evidence: `app/limits.py`, `deploy/auto-maintenance.sh`.

## Detect (DE)
### DE.CM: Continuous monitoring
**Status: Met**
Code rules watch attack traffic around the clock, and real-time alerts reach the owner through Google Cloud Monitoring. The SOC for AI (soc.html) follows every log in real time (the AI's guardrails and outputs, web, firewall, database, system and Cloudflare), matches each line against a library of 184 named attacks, groups them into incidents that Albert, the AI SOC Analyst, triages, and proposes blocks only a human can approve. An on-server integrity check compares the site and the app's code with the deployed commit every 5 minutes and raises a confirmed difference as a critical SOC alert (alert-only for now).
Evidence: `app/cipher/detect.py`, `app/alerts.py`, `deploy/alert-policy.json`, `app/soc/`, `deploy/integrity-check.py`.

### DE.AE: Adverse event analysis
**Status: Met**
Each attack run is analyzed: the AI SOC writes an incident report covering what was tried, what was blocked and where it came from.
Evidence: `app/cipher/detect.py`, `site/cipher-report.html`.

## Respond (RS)
### RS.MA: Incident management
**Status: Partly met**
Incidents are detected, alerted and handled by the owner, but there is no written, tested incident response plan or tabletop exercise.
Evidence: `app/alerts.py`, `SECURITY.md`.

### RS.AN: Incident analysis
**Status: Met**
Every attack run produces an incident report, and real issues are traced to their root cause before they are fixed.
Evidence: `site/cipher-report.html`, `tests/`.

### RS.CO: Incident response reporting and communication
**Status: Partly met**
There is a published way to report vulnerabilities. A fictional company has no customers or regulators to notify, so there is no notification process.
Evidence: `SECURITY.md`.

### RS.MI: Incident mitigation
**Status: Met**
Attacks are contained automatically: a source is flagged after 15 blocked attacks and refused for the rest of the run after 100, and each browser and network may start one attack run per day.
Evidence: `app/cipher/detect.py`, `app/limits.py`.

## Recover (RC)
### RC.RP: Incident recovery plan execution
**Status: Partly met**
The site can be rebuilt from the repository, the server restarts itself after updates and the demo data resets to a known state every night. Recovery is not written up as a tested plan.
Evidence: `deploy/update.sh`, `db/nightly_reset.sql`.

### RC.CO: Incident recovery communication
**Status: Partly met**
Recovery communication would be a notice on the site from the owner. There is no formal communication plan.
Evidence: `site/about.html`.
