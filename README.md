<p align="center"><a href="https://tuckerpaymentprocessing.com"><img src="docs/banner.png" alt="Tucker Payment Processing: An AI Governance, Technology and Security Demonstration" width="100%"></a></p>

**Live site:** https://tuckerpaymentprocessing.com · **Site scorecard:** [third-party security scans](https://tuckerpaymentprocessing.com/about.html#scans)

Tucker Payment Processing is a **fictional** payment company with **real** AI. It shows how a customer-facing AI should
be governed and secured: what it is allowed to do, what it is never allowed to do and how every guardrail can be
watched in real time. Nothing on the site is faked: the chats, the store orders, the attacks and the security
monitoring all run live against the real server.

Designed and built by **Michael Cunningham** of [Root Cause Associates](https://rootcauseassociates.com) with AI-assisted development, from concept to production in under a month.

## What you can do on the site
| Page | What happens |
|---|---|
| **Home** | Chat with **Tucker**, the AI support agent (Google Gemini). A live *Behind the Scenes* panel shows every guardrail as it fires. |
| **Tucker's Treats** | A demo store. Prices, card and address come from the database, never the browser; Tucker can answer questions about your order. |
| **Cipher's Lair** | Press one button and **Cipher** (a scripted attacker) runs 100 real attacks against the site, mapped to the OWASP Top 10 for web apps and for LLMs: 50 by hand, then 50 at scanner speed. Tucker's defenses respond, and **Albert, the AI SOC Analyst** (a bounded Gemini agent) watches the real server logs and writes an incident report you can download as a PDF. |
| **SOC for AI** | A live security operations center for the site, with its AI at the center: every log (the AI's guardrails and outputs, web, firewall, database, system and Cloudflare) matched in real time against a library of 184 named attacks mapped to OWASP, MITRE ATT&CK and ATLAS. Incidents are triaged by **Albert**, who works from what the SOC found, never raw log lines, under his own input and output guardrails, and can only propose a Cloudflare block for the owner to approve. Includes a world map, an ATT&CK/ATLAS matrix, an incident kill-chain drill-down and a Red vs Blue view of real Cipher runs. |
| **AI GRC Platform** | Six full audits of the site (NIST CSF 2.0, NIST AI RMF, ISO/IEC 42001, ISO/IEC 27001, PCI DSS v4.0.1 and the EU AI Act on an ISO/IEC 42001 foundation), each walked through from plan and evidence requests to fieldwork, findings, the report and remediation. **Athena** drafts ratings and findings for the assessor; nothing counts until a human approves it, and every published audit shows where the two disagreed. Read-only for visitors; the owner's edit mode sits behind Cloudflare Access. |
| **About Us** | How it is built, the AI policies, the technology and the site's security scorecard. |
| **AI Policies** and **Standards** | The company's policies, which Tucker answers from (retrieval-augmented generation), a write-up for each standard the site is built to, and **Athena, the AI GRC Analyst**, who answers questions from them and names her source. |

A guided tour (Tucker, then Cipher, then Albert in the SOC, then Athena in the AI GRC Platform) walks first-time visitors through all of it.

## Architecture
```mermaid
flowchart LR
  V[Visitor] -->|HTTPS| CF[Cloudflare<br>DNS, TLS, WAF]
  CF -->|Cloudflare IPs only| AP[Apache<br>static pages + security headers]
  AP -->|/api/*| API[FastAPI app<br>guardrails in Python]
  API --> PG[(PostgreSQL<br>least-privilege roles)]
  API --> G[Google Gemini<br>paid tier]
  AP --> LOG[Every log: AI, web, firewall,<br>database, system, Cloudflare] --> SOC[SOC for AI<br>attack library, incidents]
  SOC --> AL[Albert, AI SOC Analyst<br>proposes; owner approves]
  API --> GRC[AI GRC Platform<br>six audits]
  GRC --> AT[Athena, AI GRC Analyst<br>drafts; assessor approves]
  ADMIN[Owner] -->|Identity-Aware Proxy + 2FA| VM[GCP VM]
```

## Standards
A requirement-by-requirement write-up, with links to the code and tests that prove each claim, for the
[OWASP Top 10 for LLM Applications 2026](docs/standards/owasp-llm-top-10.md), the
[OWASP Top 10 for Agentic Applications 2026](docs/standards/owasp-agentic-top-10.md), [MITRE ATLAS](docs/standards/mitre-atlas.md), the [NIST AI RMF](docs/standards/nist-ai-rmf.md) with its [Generative AI Profile (NIST AI 600-1)](docs/standards/nist-ai-600-1.md),
[ISO/IEC 42001](docs/standards/iso-42001.md) with [ISO/IEC 23894 risk management](docs/standards/iso-23894.md) and an [ISO/IEC 42005 impact assessment](docs/standards/iso-42005.md), the [EU AI Act](docs/standards/eu-ai-act.md), [Colorado's AI laws](docs/standards/colorado-ai-laws.md),
[bank model risk management (SR 26-2, formerly SR 11-7)](docs/standards/model-risk-management.md), [PCI DSS v4.0.1](docs/standards/pci-dss.md),
[SOC 2](docs/standards/soc-2.md), [ISO/IEC 27001](docs/standards/iso-27001.md) with [ISO/IEC 27005 risk management](docs/standards/iso-27005.md), the [NIST Cybersecurity Framework 2.0](docs/standards/nist-csf.md), [NIST SP 800-53](docs/standards/nist-sp-800-53.md) and the [NIST Risk Management Framework (SP 800-37)](docs/standards/nist-rmf.md). Each is published on the site as a page and a PDF. They are self-assessments, not audits.

## Guardrails
- **The model never decides authorization.** Tucker's tools are read-only lookups; who is verified and whose data can be read is decided in Python.
- **Card output is last-4 only**, masked again on the way out even if the model tries otherwise.
- **Prompt-injection and topic checks** before the model sees a message.
- **Rate limits by IP and session** (an IPv6 visitor counts as their whole /64 network, so rotating addresses doesn't dodge them), keyed by a daily-rotating HMAC so no raw IP is stored; daily and monthly AI spend caps with a graceful "Tucker's taking a nap" fallback.
- **Visitor IP addresses are never sent to the AI.**
- **Nightly reset** wipes the day's demo data and logs older than two days.

## Security and privacy by design
- Admin access is identity-based: no SSH open to the internet, only Google Identity-Aware Proxy with 2-step verification.
- The web firewall accepts traffic from Cloudflare only.
- Least privilege everywhere: each database login can do one job (the store's login can call one function and nothing else).
- Strict Content-Security-Policy, no inline scripts, no third-party scripts, fonts or trackers, one strictly necessary cookie.
- TLS 1.2+, HSTS, DNSSEC and CAA. Scored A+ by SSL Labs, Mozilla Observatory and SecurityHeaders, and the server's network scans (Qualys and OpenVAS, run on the identical staging copy) found no actionable vulnerabilities ([scorecard](https://tuckerpaymentprocessing.com/about.html#scans), raw results in `docs/scans/`).
- Two tamper checks: an hourly one from outside (below) and one on the server every 5 minutes that compares the site and the app's code with the deployed commit and raises a confirmed difference in the SOC for AI (alert-only for now).
- Secrets live only on the server, never in this repository. CodeQL, secret scanning and Dependabot (vulnerability and malware alerts, automatic security fix pull requests) check every change. See [SECURITY.md](SECURITY.md) to report an issue.

## Repository map
| Folder | What's in it |
|---|---|
| `app/` | The Python (FastAPI) application: `chat.py` (one chat turn through every guardrail), `guardrails.py`, `tools.py`, `session.py`, `limits.py`, `spend.py`, `policies.py` (RAG), `llm.py` (Gemini adapter plus a fake model for tests), `store.py`, `db.py` (parameterized queries only), `report.py` (owner's nightly report), `alerts.py` |
| `app/cipher/` | Cipher's attacks (`attacks.py`), the run engine (`runner.py`), attack detection (`detect.py`), Albert, the AI SOC Analyst (`soc.py`) and its API |
| `app/soc/` | The SOC for AI: the collector (`collect.py`), the attack library (`library.py`), Albert's guardrails (`albert_guard.py`), response approvals (`actions.py`, `admin.py`), network classification (`netclass.py`) and the public feed (`api.py`, `match.py`); build story in [docs/soc-for-ai/build-log.md](docs/soc-for-ai/build-log.md) |
| `app/grc/` | The AI GRC Platform: frameworks and roll-ups (`model.py`), the working and published copies with an append-only trail (`store.py`), the public API (`api.py`), the owner's edit mode (`admin.py`) and Athena's assessor mode (`athena.py`); her audit method per framework in `grc/knowledge/`, the audit data in `grc/seed/` (built by `db/grc_seed.py`); build story in [docs/grc-platform/build-log.md](docs/grc-platform/build-log.md) |
| `site/` | The public pages, styles and scripts (no build step, no frameworks); links to other sites and all PDFs open in a new tab |
| `db/` | Schema, least-privilege roles, fictional seed data and the nightly reset |
| `policies/` | The AI and company policies Tucker answers from |
| `deploy/` | Server setup and hardening; see [deploy/README.md](deploy/README.md) |
| `docs/standards/` | The standards write-ups (source of the site's standards pages and PDFs) |
| `ops/live_watch.py` | Hourly outside-in tamper check: every live file compared byte for byte with GitHub |
| `deploy/integrity-check.py` | On-server tamper check every 5 minutes (alert-only): site and app code vs the deployed commit |
| `docs/scans/` | Dated third-party scan results behind the scorecard PDFs |
| `tests/` | Automated tests proving the guardrails work (run on every push by GitHub Actions, `.github/workflows/tests.yml`) |

## Running the tests
Needs Python 3.12 and a local PostgreSQL:
```bash
pip install -r requirements.txt pytest
psql -f db/schema.sql && psql -f db/roles.sql && psql -f db/seed.sql
pytest
```
The tests use a fake model, so no AI key is needed. Every change is also tried on a separate staging server before it reaches the live site (`deploy/staging.md`).

## Stack
Google Cloud (Compute Engine, Identity-Aware Proxy, Cloud Monitoring) · Ubuntu 24.04 · Apache · Python (FastAPI) ·
PostgreSQL · Google Gemini · Cloudflare · Let's Encrypt · Resend (email) · pdfmake · ReportLab.

## Who built it
**Michael Cunningham**, information security leader (20+ years in payments, PCI and cloud security), designed and built
this site with AI-assisted development through his practice, [Root Cause Associates](https://rootcauseassociates.com)
(security advisory and consulting services, AI governance and secure AI assistants built with the same enterprise guardrails). LinkedIn: https://www.linkedin.com/in/mcunningham-infosec/

All names, customers, cards and data on the site are fictional. Tucker is Michael's real cocker spaniel and Cipher is his real cat.

## License and ownership
© 2026 Michael Cunningham. **All rights reserved.** The code is public so it can be read, reviewed and learned from:
you're welcome to study it and to run it privately to understand how it works. Copying it, hosting it or presenting
it (or something substantially based on it) as your own work requires written permission. The names Tucker Payment
Processing, Tucker, Cipher, Albert and Athena, and all artwork and images, are part of the work and are not
licensed for reuse. See [LICENSE](LICENSE).
