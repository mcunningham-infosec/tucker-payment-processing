# NIST SP 800-53 Revision 5
A quick profile of the site against all 20 control families · Self-assessment · 2026

## About this document
This is a quick profile written by Michael Cunningham: each of the 20 SP 800-53 control families, its status and the evidence behind it. It is a family-level self-assessment, not a control-by-control assessment and not an authorization to operate. Where the CSF profile says what outcomes the site achieves, this catalog shows which controls deliver them.
**How to read it.** A one-person company on a cloud platform naturally scores "not applicable" on personnel, media and physical controls (the last is inherited from Google Cloud), and "partly met" where a control expects formal plans, separate roles or long log retention that a demonstration site does not need.

## Technical families
### AC: Access Control
**Status: Met**
Least privilege everywhere: admin access only through the Identity-Aware Proxy with 2-step verification, database logins limited to what each part of the app needs, and an AI that can read but never change an account.
Evidence: `deploy/gcp-firewall.md`, `db/roles.sql`, `app/tools.py`.

### AU: Audit and Accountability
**Status: Partly met**
Security events are recorded and reported: guardrail events, attack runs and alerts feed the nightly report and Cloud Logging. Web logs are deliberately kept only two days for privacy, shorter than an audit trail standard would expect.
Evidence: `app/report.py`, `deploy/ops-agent-config.yaml`, `deploy/logrotate-apache2`.

### IA: Identification and Authentication
**Status: Met**
Admins authenticate with a Google identity and 2-step verification; database logins use operating system identity with no passwords; the AI chatbot verifies a customer before sharing account details.
Evidence: `deploy/postgres-store-login.md`, `app/chat.py`.

### SC: System and Communications Protection
**Status: Met**
All traffic uses TLS 1.2 or 1.3, the firewall accepts web traffic only from Cloudflare, the app listens only on the server itself and strict security headers are enforced.
Evidence: `deploy/apache-hardening.conf`, `deploy/gcp-firewall.md`, `deploy/tucker-api.conf`.

### SI: System and Information Integrity
**Status: Met**
The server patches itself, every input to the AI is checked, sensitive-looking output is masked and attack traffic is monitored and blocked in real time. The SOC for AI is the system monitoring (SI-4), and an on-server check verifies the site's and app's files against the deployed commit every 5 minutes (SI-7, alert-only for now).
Evidence: `deploy/auto-maintenance.sh`, `app/guardrails.py`, `app/cipher/detect.py`, `app/soc/`, `deploy/integrity-check.py`.

## Operational families
### AT: Awareness and Training
**Status: Partly met**
The only operator is a security professional. A one-person company has no workforce training program to show.
Evidence: `policies/ai-assistant-policy.md`.

### CM: Configuration Management
**Status: Met**
Every setting lives in version control, changes are tested automatically and tried on staging before production, and deployment is one scripted command.
Evidence: `deploy/update.sh`, `deploy/staging.md`, `.github/workflows/tests.yml`.

### CP: Contingency Planning
**Status: Partly met**
The site can be rebuilt from the repository and the demo data resets to a known state every night. There is one server, no failover and no written, tested contingency plan.
Evidence: `deploy/update.sh`, `db/nightly_reset.sql`.

### IR: Incident Response
**Status: Partly met**
Incidents are detected, alerted and analyzed (the AI SOC writes a report for every attack run), but there is no written incident response plan or tabletop exercise.
Evidence: `app/alerts.py`, `app/cipher/soc.py`.

### MA: Maintenance
**Status: Met**
Updates install automatically with a scheduled reboot when needed, and maintenance access goes only through the Identity-Aware Proxy.
Evidence: `deploy/auto-maintenance.sh`, `deploy/gcp-firewall.md`.

### MP: Media Protection
**Status: Not applicable**
There is no removable or physical media; storage is cloud disk managed by Google.

### PE: Physical and Environmental Protection
**Status: Not applicable**
Inherited from Google Cloud's data centers.

### PS: Personnel Security
**Status: Not applicable**
A one-person company has no hiring, screening or termination process to assess.

## Management families
### CA: Assessment, Authorization and Monitoring
**Status: Partly met**
Controls are assessed continuously by tests, attack runs and independent scanners, and these write-ups document the results. No independent official authorizes the system to operate.
Evidence: `tests/`, `docs/scans/`, `docs/standards/`.

### PL: Planning
**Status: Partly met**
The system, its boundaries and its rules are documented across the repository and the policies. There is no single formal system security plan.
Evidence: `README.md`, `deploy/README.md`, `policies/`.

### PM: Program Management
**Status: Partly met**
One accountable owner runs the security program, with published policies and standards write-ups. There is no formal program plan or separate risk executive.
Evidence: `README.md`, `docs/standards/`.

### PT: PII Processing and Transparency
**Status: Met**
A published retention policy says what is collected and for how long; there is no tracking or advertising and visitor IP addresses are never sent to the AI.
Evidence: `policies/data-retention.md`, `app/limits.py`.

### RA: Risk Assessment
**Status: Met**
Risks are identified against recognized catalogs (OWASP, MITRE ATLAS, NIST), tested by the attack simulator and scanned by independent vendors.
Evidence: `docs/standards/`, `app/cipher/attacks.py`, `docs/scans/`.

### SA: System and Services Acquisition
**Status: Partly met**
Development is secure by design: code scanning, secret scanning and dependency checks on every change, with pinned versions. Vendor terms are not formally reviewed.
Evidence: `requirements.txt`, `.github/workflows/tests.yml`.

### SR: Supply Chain Risk Management
**Status: Partly met**
Each vendor (Google, Cloudflare and Resend) is known and receives only what it needs. There is no formal supplier assessment program.
Evidence: `deploy/dns.md`, `site/about.html`.
