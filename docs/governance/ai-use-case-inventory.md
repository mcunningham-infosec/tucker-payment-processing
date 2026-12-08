# AI Use-Case Inventory
Tucker Payment Processing (fictional) - Register TPP-AI-04 · Under the AI Governance Policy (TPP-AI-00) · Owner: Michael Cunningham · Last full review 2026 · Next review: quarterly

## About this register
This is the company's record of every AI system it develops, operates or uses, required by ISO/IEC 42001 (clause 4 and controls A.4 and A.6) and by the NIST AI RMF (GOVERN 1.6, MAP 1 to 5). Nothing AI goes live without an entry, and entries are created through the AI Intake and Risk Tiering Procedure (TPP-AI-05). The register currently holds five AI use cases, four built by the company and one used to build them. AI-004 and AI-005 are the same AI, Athena, put to two different uses, so each use has its own entry, tier and assessment.

## How the inventory was built
Discovery did not rely on asking people what AI they use, because people forget the AI built into tools they already have. It covered: the application code and configuration for any call to an AI model or AI software library; the cloud and billing accounts for AI services being paid for; the API keys held on the servers; the software and services the company subscribes to, checked for AI features that are switched on; and the developer tools used to build the site. Each finding was recorded below with its owner, data and risk tier. A larger company would add department interviews, single sign-on and web proxy logs to find unapproved AI (shadow AI), and expense reports to find AI paid for on a card.

## Fields recorded for every use case
ID and name; business purpose; AI System Owner; build or buy, supplier, model and version; where it runs; who uses it and who it affects; data in and its classification; what the output is used for; whether it makes or supports a decision about a person; human oversight level; company risk tier; EU AI Act category; company role under ISO/IEC 42001; assessments completed; key controls; monitoring; status; last review and next review.

## AI-001 AI chatbot (customer support assistant)
Purpose: answers visitors' questions about the company's policies, and about a verified demo customer's own cards, transactions and orders.
AI System Owner: Michael Cunningham.
Build or buy: built by the company on Google Gemini (model pinned in configuration, gemini-3.5-flash-lite at the last review), through the paid Gemini API.
Where it runs: the company's server on Google Cloud; the model is called through Google's API.
Users and affected people: anonymous public visitors; the demo customers whose fictional records it can read.
Data in: visitor messages; the four customer-facing policies, retrieved section by section; through ten read-only tools, a verified demo customer's own cards (last four digits only), transactions and orders. Classification: Confidential (fictional). Restricted data is masked and never collected.
Output used for: answers shown to the visitor. It changes nothing: it cannot issue refunds, move money or edit records.
Decision about a person: no. It neither makes nor recommends a decision about anyone.
Human oversight: human on the loop. The Owner receives real-time alerts and a nightly report, and can pause the system instantly; in a real deployment customers could always reach a human.
Company risk tier: High. It faces the public, handles customer financial records and is the main target for prompt injection and data extraction.
EU AI Act category: limited risk (transparency): it identifies itself as AI. Not high-risk: it is not used for credit decisions or any other Annex III purpose.
ISO/IEC 42001 role: AI provider (built on a general-purpose model from an upstream supplier).
Assessments: AI risk assessment (TPP-AI-06, section AI-001); AI system impact assessment (ISO/IEC 42005 write-up); OWASP Top 10 for LLM and Agentic Applications, MITRE ATLAS and NIST AI 600-1 mappings; independent web scans; supplier review of Google (paid service, no training on prompts).
Key controls: identity checks in code before any lookup; read-only tools scoped to the verified customer; prompt-injection detection; topic limit; output filter for card numbers, Social Security numbers and secrets; message length and rate limits; per-network fair share of the AI budget; daily and monthly spend caps with a hard limit at Google; pause mode.
Monitoring: guardrail events recorded without chat text; nightly security and activity report; real-time alerts; on-demand live attack runs of 100 attacks.
Status: production. Last review: 2026. Next review: quarterly, or on any change of model, tools or data.

## AI-002 AI SOC (security analyst agent)
Purpose: reviews the events from one run of the attack simulator and writes an incident report: what was attempted, what was blocked and what it means.
AI System Owner: Michael Cunningham.
Build or buy: built by the company on Google Gemini (the same model as AI-001, pinned in configuration, gemini-3.5-flash-lite at the last review), through the same paid API and spending controls.
Where it runs: the company's server on Google Cloud.
Users and affected people: site visitors who start an attack run and read the report; the Owner.
Data in: the security events from a single attack run, which include attacker-written text. Classification: Internal. No customer data.
Output used for: a written incident report shown on the site. Its only tool reads more of the same run's events; nothing it can call acts, so it cannot block, change settings or touch customer data.
Decision about a person: no.
Human oversight: human on the loop. Its report is advisory and changes nothing.
Company risk tier: Medium. It reads hostile input by design, so indirect prompt injection is its main risk, but it has no ability to act and sees no customer data.
EU AI Act category: minimal risk.
ISO/IEC 42001 role: AI provider.
Assessments: AI risk assessment (TPP-AI-06, section AI-002); AI system impact assessment (ISO/IEC 42005 write-up); OWASP Top 10 for Agentic Applications mapping.
Key controls: the run's timeline is built by Python and marked as untrusted data the model must never follow; one read-only tool, no action-taking tools; output length limits; shared spending caps; runs only on demand, one at a time.
Monitoring: each run's report and errors logged; covered by the nightly report and alerts.
Status: production. Last review: 2026. Next review: quarterly.

## AI-004 AI GRC analyst (governance and compliance assistant)
Purpose: answers visitors' questions about the company's policies, its AI governance program, how it maps to standards and laws, and what its formal assessments found, citing the document each answer comes from. It can also explain governance, risk and compliance practice in general terms. It does not write documents for visitors.
AI System Owner: Michael Cunningham.
Build or buy: built by the company on Google Gemini (the same model as AI-001, pinned in configuration, gemini-3.5-flash-lite at the last review), through the same paid API and spending controls. Added through the AI Intake and Risk Tiering Procedure (TPP-AI-05) in 2026.
Where it runs: the company's server on Google Cloud; the model is called through Google's API. It appears on the AI Policies, AI governance and Standards pages and on every page of the AI GRC Platform's public view.
Users and affected people: anonymous public visitors reading the governance, standards and AI GRC Platform pages.
Data in: visitor messages; sections of the company's published documents (customer policies, AI governance documents, standards write-ups and formal assessment findings), retrieved by two read-only tools; on the AI GRC Platform, the published copy of the audit being viewed, through two more read-only tools that cannot see the assessor's working copy. Classification: Public. No customer data: it has no account, card, order or transaction tools, and cannot reach the customer database.
Output used for: answers shown to the visitor. It changes nothing.
Decision about a person: no.
Human oversight: human on the loop, as for AI-001.
Company risk tier: Medium. It faces the public and could misstate the company's compliance position (an answer that says "compliant" or invents a finding would be a misleading statement), but it holds no personal data and has no ability to act.
EU AI Act category: limited risk (transparency): it identifies itself as AI.
ISO/IEC 42001 role: AI provider.
Assessments: AI risk assessment (TPP-AI-06, section AI-004); tiering record (TPP-AI-05); AI system impact assessment (ISO/IEC 42005 write-up); OWASP Top 10 for LLM Applications mapping.
Key controls: document-only tools (no customer data or actions) over a library loaded from the company's own files, never the internet or visitor input; answers grounded in retrieved sections with the source named, and only sources her search returned may be cited; code checks every cited document against the library and removes unknown ones, and on the AI GRC Platform checks every cited control against the named audit's published record; code adds a correction to any claim that the company is compliant or certified; complete findings summaries with exact counts; instructed never to draft documents, give legal advice or critique the documents; the same input cleanup, prompt-injection detection (single and split message), output filter, message and rate limits, fair share and spend caps as AI-001; at most four model rounds, the last with no tools; least privilege per page in both directions; fixed, non-AI refusals marked as such; automated tests on every change.
Monitoring: guardrail events recorded without chat text; nightly security and activity report; real-time alerts.
Status: production. Last review: 2026. Next review: quarterly, or on any change of model, tools or document set.

## AI-005 AI audit assistant (Athena in the AI GRC Platform's assessor mode)
Purpose: drafts audit work for the assessor in the AI GRC Platform: a proposed rating for each control or requirement from the evidence on file, the reasoning behind it, draft findings and the follow-up questions to ask. It also runs blind calibration, rating controls without seeing the assessor's ratings so the two can be compared.
AI System Owner: Michael Cunningham.
Build or buy: built by the company on the same Google Gemini model and paid API as AI-004, through the same spending controls. Added through the AI Intake and Risk Tiering Procedure (TPP-AI-05) in 2026 as a new intended use of an existing AI system.
Where it runs: the company's server on Google Cloud, behind the AI GRC Platform's admin pages, which only the owner can reach (Cloudflare Access sign-in, checked again by the application).
Users and affected people: the assessor. Indirectly, anyone who reads a published audit, since the assessor's final ratings may start from her drafts.
Data in: the audit's working copy: the framework's control text, evidence descriptions, interview and observation notes and test results for the controls in the batch. Classification: Internal. No customer data, no card data and no raw attack payloads (attack runs reach her as labels and counts).
Output used for: drafts that the assessor accepts, edits or rejects. A draft is stored as pending and counts for nothing until the assessor decides; the report, the roadmap and every published figure are built only from approved content.
Decision about a person: no. It supports a decision a person makes about a control, not about a person.
Human oversight: human in the loop. Every draft needs the assessor's decision, a changed rating needs a written basis, and the audit cannot be published while any draft is open.
Company risk tier: Medium (internal data; supports a human decision; writes drafts only, never final results).
EU AI Act category: minimal risk: an internal tool used by the provider itself, with no decision about people.
ISO/IEC 42001 role: AI provider and AI user.
Assessments: AI risk assessment (TPP-AI-06, section AI-005); tiering record (TPP-AI-05); AI system impact assessment (ISO/IEC 42005 write-up).
Key controls: owner-only access; drafts stored as pending and kept apart from the assessor's own ratings; output must be strict JSON on the framework's own rating scale, and code rejects anything else; evidence that reads like an instruction to the assessor is withheld from her and flagged; attack evidence reduced to labels and counts; her instructions (the audit method for each framework) loaded from the company's own files; work sent in small batches with a cost estimate first and the same daily and monthly spend caps as AI-001; record locks so a draft never overwrites an edit the assessor made meanwhile; every draft and decision written to an append-only audit trail; blind calibration that hides the assessor's ratings and reasons; a public AI-use disclosure showing where she and the assessor disagreed.
Monitoring: the audit trail; agreement rate from calibration runs; spend in the nightly report.
Status: production (demonstration). Last review: 2026. Next review: every six months, or on any change of model, frameworks or method.

## AI-003 AI-assisted software development
Purpose: helps write, test and document the company's website and tools.
AI System Owner: Michael Cunningham.
Build or buy: bought. Claude Code (Anthropic), a development tool used by the developer; not part of the running website.
Where it runs: the developer's environment, calling the supplier's service.
Users and affected people: the developer; indirectly, site visitors, through the code it helps produce.
Data in: the company's source code and documentation, which are public. Classification: Internal at most. No secrets, production data or customer data.
Output used for: code and documentation, which a person reviews before merging.
Decision about a person: no.
Human oversight: human in the loop. Nothing it writes reaches production without a person's review and the automated checks.
Company risk tier: Medium. Insecure or incorrect generated code is the main risk, and the review and testing gates exist to catch it.
EU AI Act category: minimal risk.
ISO/IEC 42001 role: AI user (customer).
Assessments: tiering record (TPP-AI-05); supplier terms reviewed; covered by the AI Acceptable Use Standard rules for AI-assisted coding.
Key controls: human code review; 100+ automated tests; CodeQL code scanning, secret scanning and dependency checks on every change; changes go to staging before production; no secrets in the repository or in prompts.
Monitoring: every change is in the public commit history, with test and scan results.
Status: in use. Last review: 2026. Next review: annually.

## Checked and found no AI in use
Payment processing: none. The demonstration site processes no real payments and uses no fraud or credit model; if one were added it would need an entry, and a credit-scoring model would be high-risk under the EU AI Act. Hosting, DNS and security services were checked for AI features that act on company data; any that are added will go through intake.

## Retired use cases
None yet. Retired entries stay in the register with their retirement date and reason, and confirmation that keys, access and data were removed.
