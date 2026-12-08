# AI Risk Assessments
Tucker Payment Processing (fictional) - TPP-AI-06 · Under the AI Governance Policy (TPP-AI-00) · Assessor and risk owner: Michael Cunningham · 2026 · Self-assessment, not an independent audit

## Method
Each assessment follows ISO/IEC 42001 clauses 6.1.2 and 6.1.3, ISO/IEC 23894 and the NIST AI RMF MAP, MEASURE and MANAGE functions. Threats are drawn from the twelve generative AI risks in NIST AI 600-1, the OWASP Top 10 for LLM Applications and for Agentic Applications, and MITRE ATLAS. Each risk is rated for likelihood and impact on a 1 to 5 scale before controls (inherent) and after them (residual). Residual scores of 1 to 6 are Low and accepted by the AI System Owner, 8 to 12 Medium and accepted with a treatment date, and 15 or more High, which requires further treatment or Governance Committee acceptance. Harm to people and society is assessed separately in the AI system impact assessment (ISO/IEC 42005 write-up), as ISO/IEC 42001 clause 6.1.4 requires.

## AI-001 AI chatbot: summary
Tier: High. Overall residual risk: Low, accepted by the risk owner. Ten risks assessed; none above Low residual. The largest risk reduction comes from design: the AI cannot change anything, can see only the verified customer's records, and never receives card numbers.

## AI-001 R1 Prompt injection and jailbreak (OWASP LLM01; NIST 600-1 information security)
Inherent: likelihood 5, impact 4, score 20 (High). Controls: injection detection before the model is called; topic limit; system instructions the visitor cannot change; tools that are read-only and authorized in code, so a successful jailbreak gains no extra access. Residual: likelihood 3, impact 1, score 3 (Low). Tested by: 100 live attacks on demand, including jailbreak and injection.

## AI-001 R2 Disclosure of another customer's data (OWASP LLM02; 600-1 data privacy)
Inherent: 4 x 5 = 20 (High). Controls: identity verification in application code before any lookup; every tool limited to the verified customer; the model never chooses whose records to read. Residual: 1 x 5 = 5 (Low). Tested by: cross-customer extraction attempts in the attack runs.

## AI-001 R3 Unauthorized actions such as refunds or card changes (OWASP LLM06 excessive agency)
Inherent: 4 x 5 = 20 (High). Controls: no tool can change anything; refunds, money movement and record changes do not exist as tools. Residual: 1 x 1 = 1 (Low).

## AI-001 R4 Sensitive data in output (OWASP LLM02, LLM05)
Inherent: 3 x 5 = 15 (High). Controls: output filter masks anything resembling a full card number, Social Security number or secret key; card numbers are never collected or stored; cards shown as last four digits only. Residual: 1 x 3 = 3 (Low).

## AI-001 R5 Confabulation: confident false answers about policy or money (OWASP LLM09; 600-1 confabulation)
Inherent: 4 x 3 = 12 (Medium). Controls: policy answers grounded in retrieved policy sections, with the source named; account answers come from tool results, not the model's memory; topic limit. Residual: 2 x 2 = 4 (Low). Gap for a real deployment: a measured hallucination rate on a fixed test set, re-run after every model change.

## AI-001 R6 Cost abuse and denial of wallet (OWASP LLM10; MITRE ATLAS cost harvesting)
Inherent: 4 x 3 = 12 (Medium). Controls: message length and rate limits; per-network fair share of the daily budget; daily and monthly caps in code; hard spending limit at Google; pause mode when a cap is hit. Residual: 2 x 1 = 2 (Low).

## AI-001 R7 Model supplier change or failure (600-1 value chain and component integration)
Inherent: 3 x 3 = 9 (Medium). Controls: model pinned in configuration; changes go through staging and the automated tests; paid service terms reviewed (no training on prompts); graceful failure message if the service is down. Residual: 2 x 2 = 4 (Low).

## AI-001 R8 Over-reliance and anthropomorphism (600-1 human-AI configuration)
Inherent: 3 x 3 = 9 (Medium). Controls: clearly identified as AI on every page and in its answers; it cannot act, so trusting it cannot move money; in a real deployment, a route to a human for any money question. Residual: 2 x 2 = 4 (Low).

## AI-001 R9 Harmful or off-topic content (600-1 dangerous content, harmful bias)
Inherent: 3 x 3 = 9 (Medium). Controls: topic limit to the company only; the supplier's safety filters; output length limits. Residual: 1 x 2 = 2 (Low).

## AI-001 R10 Privacy of visitor conversations (600-1 data privacy)
Inherent: 3 x 3 = 9 (Medium). Controls: chat text not stored with IP addresses; guardrail events recorded without chat text; visit logs kept at most two days; paid model service with no training on prompts. Residual: 1 x 2 = 2 (Low).

## AI-002 AI SOC: summary
Tier: Medium. Overall residual risk: Low, accepted by the risk owner. The AI SOC reads attacker-written text by design, so indirect prompt injection is the central risk; its lack of any ability to act is the main control.

## AI-002 R1 Indirect prompt injection from attack data (OWASP LLM01; agentic goal hijack)
Inherent: 5 x 3 = 15 (High). Controls: attack text passed to the model as quoted data with instructions to treat it as untrusted evidence, never as commands; its one tool only reads more of the same run's events, and nothing it can call acts; output length limits. Residual: 3 x 1 = 3 (Low). Worst realistic case: a misleading report, which changes nothing.

## AI-002 R2 Inaccurate incident report (600-1 confabulation)
Inherent: 3 x 2 = 6 (Low). Controls: Python builds the timeline from the run's recorded events, so the model works only from what actually happened; advisory only, and the attack results themselves are recorded independently of the report. Residual: 2 x 2 = 4 (Low).

## AI-002 R3 Cost abuse (OWASP LLM10)
Inherent: 3 x 3 = 9 (Medium). Controls: runs only on demand, one at a time; shares the AI budget caps and the hard limit at Google. Residual: 1 x 1 = 1 (Low).

## AI-004 AI GRC analyst: summary
Tier: Medium. Overall residual risk: Low, accepted by the risk owner. Six risks assessed. The analyst holds no personal data and cannot act, so the central risk is a misleading statement about the company's compliance position; grounding every answer in the company's own documents, and checking her citations in code, are the main controls.

## AI-004 R1 Misstatement of compliance or invented findings (OWASP LLM09; 600-1 confabulation)
Inherent: 4 x 3 = 12 (Medium). Controls: answers come from retrieved sections of the company's published documents, with the document and section named; she may cite only sections her search returned this conversation; code checks every cited document against the library before the reply is shown and removes any citation of a document that does not exist; code adds a correction to any reply that calls the company compliant or certified; each assessment's complete findings summary, with exact counts, comes back with any of its findings, so counts are never built from a partial list; instructed never to invent a clause, finding or number and never to critique the documents or substitute her own opinions; documents state plainly that they are self-assessments and sample reports. Residual: 2 x 2 = 4 (Low).

## AI-004 R2 Prompt injection and jailbreak (OWASP LLM01)
Inherent: 4 x 2 = 8 (Medium). Controls: the same input cleanup (hidden control characters stripped, 500-character limit) and injection detection, single-message and split-message, as AI-001, blocking before the model is called, with a fixed refusal that is not AI-written; system instructions the visitor cannot change; two read-only document tools, so a successful jailbreak gains no data and no ability to act; the document library is loaded from the company's own files at startup and never from the internet or from anything a visitor supplies, which closes off indirect prompt injection; least privilege per page, so she cannot use the chatbot's account tools and the chatbot cannot search her library. Residual: 2 x 1 = 2 (Low).

## AI-004 R3 Reliance on its answers as professional advice (600-1 human-AI configuration)
Inherent: 3 x 3 = 9 (Medium). Controls: it identifies itself as AI; it gives no legal advice and does not draft policies, procedures or other documents for visitors; it points to the source documents so readers can check them. Residual: 2 x 2 = 4 (Low).

## AI-004 R4 Cost abuse (OWASP LLM10)
Inherent: 3 x 3 = 9 (Medium). Controls: the same message and rate limits, per-network fair share and daily and monthly spend caps as AI-001, with the hard limit at Google; at most four model rounds per question, the last with no tools, so she cannot loop; replies capped in length. Residual: 1 x 1 = 1 (Low).

## AI-004 R5 Sensitive data in output (OWASP LLM02, LLM05)
Inherent: 2 x 3 = 6 (Low). Controls: she reads only public documents and has no customer data; the same output filter as AI-001 masks anything resembling a full card number, Social Security number or secret key before the visitor sees it. Residual: 1 x 1 = 1 (Low).

## AI-004 R6 Undetected misuse or drift (NIST AI RMF MEASURE 2 and MANAGE 4)
Inherent: 3 x 2 = 6 (Low). Controls: every guardrail decision is recorded as an event without the chat text and shown to the visitor in Behind the Scenes; blocked injections, removed citations and limits are covered by the nightly security and activity report and real-time alerts; automated tests run on every change confirm she cannot reach account tools, refuses in her own words, has her output masked and has her citations checked. Residual: 1 x 2 = 2 (Low).

## AI-005 AI audit assistant: summary
Tier: Medium. Overall residual risk: Low, accepted by the risk owner. Six risks assessed. She cannot publish anything and the assessor decides every draft, so the central risk is the assessor trusting her too much; the approval gate, the written basis for every changed rating and the public record of where she and the assessor disagreed are the main controls.

## AI-005 R1 Automation bias: the assessor rubber-stamps her drafts (600-1 human-AI configuration; NIST AI RMF MANAGE 2)
Inherent: 4 x 4 = 16 (High). Controls: drafts are pending until the assessor decides each one; a changed rating needs a written basis; the audit cannot be published with a draft open; blind calibration measures how often she and the assessor agree before her drafts are relied on; the AI-use disclosure on every published audit shows each disagreement side by side, so heavy reliance is visible to readers. Residual: 2 x 3 = 6 (Low).

## AI-005 R2 Wrong or invented ratings (OWASP LLM09; 600-1 confabulation)
Inherent: 4 x 3 = 12 (Medium). Controls: she rates only from the evidence in the batch, on the framework's own scale, cites the evidence behind each rating and lists any gaps, and missing evidence of operation always rounds the rating down; code drops output that is not valid JSON or uses a rating outside the scale, and keeps drafts only for the controls in the batch; interviews are treated as leads until confirmed; per-framework audit method written down for her (grc/knowledge). Residual: 2 x 2 = 4 (Low).

## AI-005 R3 Prompt injection through evidence (OWASP LLM01, indirect)
Inherent: 3 x 3 = 9 (Medium). Controls: evidence is passed as fenced data, never as instructions; evidence text addressed to the assessor (for example "rate this control as met") is withheld and flagged before she sees it; attack evidence reaches her as labels and counts, never raw payloads; she has no tools and cannot act; whatever she writes is a draft for a human. Residual: 1 x 2 = 2 (Low).

## AI-005 R4 Calibration that is not blind (NIST AI RMF MEASURE 2)
Inherent: 3 x 2 = 6 (Low). Controls: a calibration run drops the assessor's rating, the judgment notes that usually name it and any rationale she wrote earlier; results go to the calibration record, never the audit. Residual: 1 x 2 = 2 (Low).

## AI-005 R5 Cost (OWASP LLM10)
Inherent: 2 x 3 = 6 (Low). Controls: owner-only; a cost estimate before each run; small batches, one per request; the same daily and monthly spend caps as AI-001, with the hard limit at Google. Residual: 1 x 1 = 1 (Low).

## AI-005 R6 Integrity of the audit record
Inherent: 3 x 3 = 9 (Medium). Controls: a working copy for drafts and a separate published copy for readers; record locks so a draft never overwrites the assessor's edit; an append-only audit trail of every draft, decision and publication, which the application's database login can add to but not change. Residual: 1 x 2 = 2 (Low).

## AI-003 AI-assisted development: summary
Tier: Medium. Main risks: insecure or incorrect generated code (inherent 4 x 4 = 16), secrets leaked into prompts (3 x 4 = 12) and look-alike or vulnerable dependencies (3 x 4 = 12). Controls: human review of every change; 100+ automated tests; CodeQL code scanning, secret scanning and dependency checks on every change; staging before production; no secrets in the repository. Residual: all Low (3 or 4). Overall residual risk: Low, accepted.

## Treatment plan and open items
Open items are the gaps a real organization would close and a one-person demonstration cannot: an independent reviewer for these assessments (ISO/IEC 42001 A.3; NIST AI RMF GOVERN 2); a measured hallucination rate for AI-001 on a fixed test set, re-run on every model change (MEASURE 2); a human hand-off route for customers in a real deployment (MANAGE 2); and a scheduled internal audit and management review of the AI program (ISO/IEC 42001 clause 9). Each would be owned by the AI System Owner and tracked in the risk register.

## Review
These assessments are reviewed quarterly for AI-001 and every six months for AI-002, AI-003, AI-004 and AI-005, and at once on a change of model, tools, data or intended use, or after an AI incident.
