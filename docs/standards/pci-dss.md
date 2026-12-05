# PCI DSS v4.0.1
How the store and support chat are built to the payment card industry's security standard · Self-assessment · 2026

## About this document
This is a self-assessment written by Michael Cunningham of Root Cause Associates, who has run PCI DSS programs in payments companies for about twenty years. It is not a Report on Compliance or a Self-Assessment Questionnaire, and no Qualified Security Assessor has reviewed it. Tucker Payment Processing is fictional and handles no real cards; every card on the site is invented. This document shows how the site would stand against the PCI Data Security Standard (version 4.0.1, the current version) if those cards were real.
The most important PCI decision is made before any control: keep card data out. A full card number is never typed into this site, never sent by a browser, never stored and never shown to the AI. Cards exist only as the last four digits and a random token standing in for a vaulted card, the way a merchant using a payment processor's tokenization works. That design shrinks the cardholder data environment to almost nothing, which is the cheapest and strongest PCI control there is.
**Full assessment.** The [full PCI DSS v4.0.1 assessment report (PDF)](assessments/pci-dss-assessment-report.pdf) goes much deeper, laid out like a Report on Compliance: all 63 defined requirements tested with ROC result values, a cardholder data flow, a compensating control worksheet, a prioritized remediation plan and an Attestation of Compliance summary (unsigned; this is a demonstration, not a ROC). The overall status is Non-compliant, with the gaps in program controls such as logging retention, quarterly ASV scans and an incident response plan. The [assessment workbook (Excel)](assessments/pci-dss-assessment-workbook.xlsx) shows every requirement with its result and evidence. The statuses below are the quick view; the full assessment is stricter and is the authoritative result.
**Assessment plan.** The [assessment plan (PDF)](assessments/pci-dss-assessment-plan.pdf) shows how the assessment was planned before any testing: its objectives, scope and criteria, methods, sampling, scoring and the ten engagement steps, with a map to an ISO 19011 audit plan.

## The twelve requirements
### Requirement 1: Install and maintain network security controls
**Status: Met**
The Google Cloud firewall accepts web traffic only from Cloudflare's published addresses, so nobody can reach the server directly. Admin access (SSH) is open only to Google's Identity-Aware Proxy, never to the internet, and the server does not even answer pings. A host firewall (ufw) runs on the server as well.
Evidence: `deploy/gcp-firewall.md`, `deploy/auto-maintenance.sh`.

### Requirement 2: Apply secure configurations to all system components
**Status: Met**
The web server hides its version, refuses TRACE, PUT and DELETE, lists no directories, serves no backup or configuration files and limits request sizes. The API's built-in documentation pages are switched off. The configuration lives in version control, and the attack simulator checks these settings on every run.
Evidence: `deploy/apache-hardening.conf`, `app/main.py`; the attack simulator's nine security misconfiguration attacks.

### Requirement 3: Protect stored account data
**Status: Met**
No full card number (PAN) is stored anywhere. The cards table holds only the brand, the last four digits, the expiry date, the status and a random vault token. Sensitive authentication data (the CVV and PIN) is never collected. Card numbers are masked to the last four digits everywhere they appear.
Evidence: `db/schema.sql`, `app/tools.py`, `app/store.py`, `policies/card-security-and-privacy.md`.

### Requirement 4: Protect cardholder data with strong cryptography in transit
**Status: Met**
Only TLS 1.2 and 1.3 are accepted; TLS 1.0 and 1.1 were switched off and confirmed by SSL Labs (A+ on every address). HSTS is set for two years with preload, so browsers will only ever use HTTPS, and the domain has been submitted to the browsers' built-in preload list.
Evidence: `deploy/apache-hardening.conf`, `deploy/dns.md`, `docs/scans/2026-11-24/results.json`.

### Requirement 5: Protect all systems and networks from malicious software
**Status: Partly met**
The server installs operating system security updates automatically every day, fail2ban blocks repeated attacks and nothing on the site accepts file uploads. No anti-malware software runs on the Linux server. PCI allows that for systems not commonly affected by malware, but only with a documented, periodic evaluation (requirement 5.2.3), which a real company would keep on file.
Evidence: `deploy/auto-maintenance.sh`.

### Requirement 6: Develop and maintain secure systems and software
**Status: Met**
Secure development: every change on GitHub is scanned by CodeQL, secret scanning and Dependabot, runtime dependencies are pinned (one held to a major version), and more than 110 automated tests check the security behavior. Public-facing protection: Cloudflare's managed web application firewall sits in front of the site. Payment page scripts (requirement 6.4.3): the store and checkout pages run only the site's own scripts, enforced by a strict Content-Security-Policy, with no third-party code at all. Prices and totals are computed on the server only. Pre-production (requirements 6.5.3 to 6.5.6): changes are tested on a separate staging environment with its own server, database and secrets, behind a login only the owner can pass. It holds only fictional demo data and never real card numbers (there are none anywhere), and only code moves from staging to production, never test data.
Evidence: `requirements.txt`, `tests/`, `deploy/apache-hardening.conf`, `app/store.py`, `tests/test_store.py`, `deploy/staging.md`.

### Requirement 7: Restrict access by business need to know
**Status: Met**
Least privilege at every layer. The chat's database login can only read company data and write to its own logs. The store's login can call exactly one database function, which re-prices every order itself. The AI's tools only ever return the verified customer's own records, and each chat page gets only the tools it needs.
Evidence: `db/roles.sql`, `app/tools.py`, `tests/test_store.py`, `tests/test_page_chats.py`.

### Requirement 8: Identify users and authenticate access
**Status: Met**
Administrator access requires a Google identity with 2-step verification through the Identity-Aware Proxy, so multi-factor authentication protects every admin login. The application's database logins use the operating system's own identity rather than passwords, so there is no database password to steal. Customer identity checks lock after three failures in a session and ten per network per hour, and the session ID changes the moment a customer is verified.
Evidence: `deploy/gcp-firewall.md`, `deploy/postgres-store-login.md`, `app/tools.py`, `app/session.py`, `tests/test_limits.py`.

### Requirement 9: Restrict physical access to cardholder data
**Status: Met**
There is no office and no paper. The server runs in Google Cloud's data centers, and physical security is inherited from Google Cloud, which is assessed as a PCI DSS service provider. A real company would keep the provider's Attestation of Compliance and a responsibility matrix on file.

### Requirement 10: Log and monitor all access
**Status: Partly met**
Monitoring is real: a nightly security report covers every visitor, guardrail event and attack, and real-time alerts reach the owner through Google Cloud Monitoring. The SOC for AI reviews every log automatically as it is written (requirement 10.4.1.1 asks for automated log review). But PCI requires keeping audit logs for at least 12 months, with three months immediately available. This demo deliberately keeps web logs for only two days because they hold visitors' IP addresses and there are no real cards to protect. A real deployment would send logs to a protected central store and keep them for the full year.
Evidence: `app/report.py`, `app/alerts.py`, `app/soc/`, `deploy/ops-agent-config.yaml`, `deploy/logrotate-apache2`.

### Requirement 11: Test security of systems and networks regularly
**Status: Partly met**
Testing is frequent: the attack simulator runs 100 real attacks against the live site, and five independent public scanners have checked it. PCI requires more formal testing: quarterly external scans by an Approved Scanning Vendor (ASV), internal vulnerability scans, an annual penetration test by a qualified independent tester, and detection of unauthorized changes to payment pages (requirement 11.6.1). A real company would contract for those. Change detection on critical files (11.5.2) has started: An on-server integrity check compares the site and the app's code with the deployed commit every 5 minutes and raises a confirmed difference as a critical SOC alert (alert-only for now).
Evidence: `app/cipher/attacks.py`, `docs/scans/`, `deploy/integrity-check.py`.

### Requirement 12: Support information security with policies and programs
**Status: Partly met**
Published security policies cover card security, data retention and AI use, and a vulnerability disclosure policy is posted. A real program would add an annual risk assessment, security awareness training, service provider management and a tested incident response plan.
Evidence: `policies/`, `SECURITY.md`.

## Where the AI fits
PCI DSS has no AI-specific requirement, but an AI that can see card data is in scope like any other system. The AI chatbot is kept out of the card data environment by design: it never receives a full card number, its replies are filtered for anything that looks like one, and it cannot move money or change a card. The principle is the one PCI applies to any connected system: treat the AI as untrusted and control what it can reach.
