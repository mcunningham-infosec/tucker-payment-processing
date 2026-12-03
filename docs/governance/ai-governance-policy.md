# AI Governance Policy
Tucker Payment Processing (fictional) - Policy TPP-AI-00 · Owner: Michael Cunningham · Approved 2026 · Review: annually and on any significant change

## Purpose
This policy sets how Tucker Payment Processing decides which AI it builds, buys and uses, who is accountable for it, and how its risks are found, treated and monitored. It is the top-level AI policy required by ISO/IEC 42001 control A.2.2, and every other AI document in this program sits under it: the AI Acceptable Use Standard (TPP-AI-02), the Approved AI Tools List (TPP-AI-03), the AI Use-Case Inventory (TPP-AI-04), the AI Intake and Risk Tiering Procedure (TPP-AI-05) and the AI Risk Assessments (TPP-AI-06). The customer-facing AI Assistant Use Policy (TPP-AI-01) describes what the AI chatbot does for visitors.

## Scope
This policy covers every AI system the company develops or operates, every AI feature inside a product or service the company buys, and every use of an AI tool by anyone working for the company, whether paid, free, personal or corporate. "AI system" follows the ISO/IEC 22989 and EU AI Act sense: a machine-based system that infers from its inputs how to generate outputs such as content, predictions, recommendations or decisions.

## Principles
AI at Tucker Payment Processing is used only where it serves a defined business purpose that is written down before it is built or bought. Every AI system has a named owner who is accountable for it. AI never decides anything about a person's money, account or eligibility without a human able to review and reverse it. AI systems get the least access they need: read-only by default, and never the ability to move money or change records. Customers are always told when they are dealing with AI. Card data, government identifiers and secrets never enter an AI prompt. AI risks are assessed before go-live, re-assessed on change and monitored in production. When an AI system misbehaves, it can be stopped without a code change.

## Roles and accountability
The Owner (Michael Cunningham) is accountable for this policy and for every AI system, and approves all high-tier AI use. In a company of one, the Owner holds every role below; the roles are written out so they can be separated as the company grows, and a real organization of any size would separate them.
AI System Owner: accountable for one AI system's purpose, inventory entry, risk assessment, controls, monitoring and retirement.
AI Governance Committee: reviews and approves high-tier use cases, accepts residual risk above the System Owner's authority, and reviews this program at least annually. In a larger company it would include Security, Privacy, Legal, Risk, Compliance and the business.
Security: owns AI threat modeling, guardrails, testing and incident response for AI.
Privacy: owns data protection impact assessments where personal data is involved.
Independent reviewer: someone who did not build the system checks its assessment and controls. This is the role a one-person company cannot fill, and it is recorded as a gap in the ISO/IEC 42001 self-assessment.

## AI life cycle requirements
Intake: no AI system or AI feature is built, bought or switched on without an intake request and an inventory entry (TPP-AI-05). Procurement may not sign for a product with AI features until that entry exists.
Tiering: each use case is tiered Low, Medium or High by the intake questionnaire, and the tier sets how deep the assessment goes.
Assessment: Medium and High use cases get an AI risk assessment and an AI system impact assessment before go-live (ISO/IEC 42001 clauses 6.1.2 to 6.1.4; ISO/IEC 42005). Personal data adds a data protection impact assessment.
Approval: Low by the System Owner, Medium by the System Owner with Security sign-off, High by the AI Governance Committee.
Verification and validation: before go-live and after every material change, the system is tested for its intended behavior and attacked for its foreseeable misuse, including prompt injection and data extraction.
Monitoring: production AI is monitored for cost, abuse, guardrail events, errors and drift, with alerts to the System Owner.
Change: a change of model, model version, data source, tools or intended use triggers re-tiering and, if the tier or risk changes, re-assessment.
Retirement: retiring an AI system removes its access, keys and data, and closes its inventory entry with the date and reason.

## Third-party AI
AI models and AI features from suppliers are assessed like any critical supplier, plus AI-specific questions: what data the supplier keeps and for how long, whether prompts or outputs are used for training, how model changes are announced, what testing the supplier publishes, and where processing happens. Contracts must prohibit training on company data unless the company agrees in writing. The company's current model supplier is Google (Gemini), used on the paid service under which prompts are not used for training.

## Transparency
Anyone talking to company AI is told it is AI before or at the start of the conversation. AI-generated content published by the company is identified as such where it could be mistaken for human work. These duties match the EU AI Act Article 50 transparency rules and Colorado's chatbot law.

## AI incidents
An AI incident is any AI behavior that exposes data, takes or recommends an unauthorized action, produces harmful or materially false output, is successfully manipulated, or breaches a cost or rate limit. Anyone who sees one reports it to the Owner at once. AI incidents follow the company's security incident process, with the AI-specific step that the affected system can be paused immediately (the AI chatbot's "taking a nap" mode) while it is investigated.

## Training and literacy
Everyone who builds, buys or uses AI for the company completes AI literacy training on joining and yearly after that, and acknowledges this policy and the AI Acceptable Use Standard. This meets the AI literacy duty in EU AI Act Article 4.

## Exceptions and enforcement
Exceptions are requested in writing, risk-assessed, approved at the level the residual risk requires, time-limited and recorded in the inventory. Use of AI outside this policy may lead to access being removed and disciplinary action.

## Alignment
This program is built to ISO/IEC 42001:2023 (clauses 4 to 10 and Annex A), uses the NIST AI Risk Management Framework and its Generative AI Profile (NIST AI 600-1) as its risk method, and maps to the EU AI Act. The site's self-assessments against each are published on the Standards page.
