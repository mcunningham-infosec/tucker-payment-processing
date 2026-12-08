# AI Intake and Risk Tiering Procedure
Tucker Payment Processing (fictional) - Procedure TPP-AI-05 · Under the AI Governance Policy (TPP-AI-00) · Owner: Michael Cunningham · 2026

## Why this exists
Every AI system enters the company through one door. Intake keeps the AI Use-Case Inventory (TPP-AI-04) complete, and tiering makes sure the effort spent assessing a use case matches its risk: a low-risk drafting aid should not wait weeks, and a system that touches customers' money should not skip a full assessment.

## When intake is required
Before building any AI system; before buying or subscribing to any AI product; before switching on an AI feature in software the company already uses; before connecting any AI tool to company data, email, files or systems; and when an existing AI system changes its model, model version, data, tools or intended use.

## Step 1: Request
The requester records: the business purpose and the problem being solved; who will use it and who it affects; build or buy, and the supplier and model if known; what data it will see and the highest classification; what its output will be used for; whether it will take actions or only produce content; and the supplier's terms on data retention and model training.

## Step 2: Tier
The tiering questionnaire scores the request. Any one "High" answer makes the use case High tier; otherwise any "Medium" answer makes it Medium; otherwise it is Low.
Data: Restricted data in scope is not allowed (redesign required). Confidential or customer data is High. Internal is Medium. Public only is Low.
Audience: faces customers or the public is High. Internal staff only is Low.
Decisions: makes or recommends a decision about a person's money, account, credit, employment or eligibility is High (and may be EU AI Act high-risk). Supports a decision a person makes is Medium. No decision is Low.
Autonomy: can take actions, call tools that change things or spend money is High. Read-only tools is Medium. Produces content for a person to use is Low.
Regulated area: falls in an EU AI Act Annex III area or under another AI law (such as Colorado's) is High.
Supplier: trains on company data or has no clear data terms is not allowed until fixed. Enterprise terms with no training and limited retention is Low.

## Step 3: Assess, in proportion to the tier
Low: inventory entry and a short review of the supplier's terms and the intended use, signed off by the AI System Owner. Target: two business days.
Medium: inventory entry, AI risk assessment (TPP-AI-06 format), supplier review and a test of the main misuse case, with Security sign-off. Target: two weeks.
High: everything for Medium, plus an AI system impact assessment (ISO/IEC 42001 6.1.4, ISO/IEC 42005), a data protection impact assessment if personal data is involved, an EU AI Act classification, adversarial testing before go-live (prompt injection, data extraction, abuse of tools and cost), and approval by the AI Governance Committee. Target: four to six weeks.

## Step 4: Decide and record
The approver approves, approves with conditions, or rejects. Approved use cases get an inventory entry with their tier, controls, monitoring and review date; tools are added to the Approved AI Tools List (TPP-AI-03) with their conditions. Rejections are recorded with the reason, so the same request is not reassessed from scratch.

## Step 5: Monitor and review
High tier is reviewed quarterly, Medium every six months and Low yearly, and any of them at once on a material change or an AI incident. Reviews confirm the entry is accurate, the controls still work and the residual risk is still acceptable.

## How the current use cases were tiered
AI-001 AI chatbot: High (faces the public; reads customer financial records, fictional on this site). AI-002 AI SOC: Medium (reads hostile input; internal data; no actions). AI-003 AI-assisted development: Medium (affects production code; human review and automated checks before every change). AI-004 AI GRC analyst: Medium (faces the public and speaks about the company's compliance position; public documents only, no customer data, no actions). AI-005 AI audit assistant: Medium (internal audit data; supports the assessor's decision; writes drafts only, which count for nothing until the assessor approves them). AI-004 went through this procedure as a new request: the intake form, the tiering questionnaire, a Medium-tier risk assessment (TPP-AI-06) and an impact assessment, before it went live. AI-005 went through it as a change of intended use of the same AI, as Step 1 requires: the same model, a new purpose, new data and new users, so it was tiered and assessed in its own right rather than folded into AI-004.
