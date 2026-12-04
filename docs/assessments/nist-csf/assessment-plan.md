# NIST CSF 2.0 Assessment Plan
Tucker Payment Processing · Self-assessment (first-party) · 2026

## About this plan
This is the plan behind the Tucker Payment Processing NIST CSF 2.0 assessment. In NIST terms it is the security assessment plan that SP 800-53A asks for and that the Assess step of the Risk Management Framework (SP 800-37) has an assessor prepare and get approved before testing starts. In ISO 19011 terms it is the audit plan: objectives, scope, criteria, methods, roles, schedule and reporting, agreed before fieldwork.
Honest note: this plan was written down after the 2026 assessment, from the assessment's own records (the report and the control workbook). On a client engagement the plan is drafted first, agreed with the client and approved before any evidence is collected. The next Tucker assessment will follow that order.

## 1. Objectives (why)
Establish Tucker Payment Processing's current cybersecurity posture against the NIST Cybersecurity Framework (CSF) 2.0.
Set a target profile for each CSF function and measure the gap to it.
Test the underlying controls against NIST SP 800-53 Revision 5, so the CSF profile rests on tested evidence rather than opinion.
Produce findings with recommendations and a prioritized remediation roadmap that management responds to.

## 2. Scope (what)
System: the Tucker Payment Processing website and its supporting infrastructure. That is the public website and demo store, the AI customer-support chatbot (Google Gemini) with read-only tools, the attack simulator and the AI security analyst (AI SOC), one Ubuntu virtual machine in Google Cloud running Apache, a Python application and PostgreSQL, the separate staging environment, Cloudflare (DNS, TLS, web protection), GitHub (source, CI, code and dependency scanning) and Resend (alert email).
Data: all customer and card data is fictional and is reset nightly. Real visitor data in scope: IP addresses and chat content.
Period: point in time, 2026.
Controls in scope: the 287 controls of the SP 800-53B Moderate baseline (the required set), plus the 83 High-only controls, tested to show the distance to a High posture. 370 in total.
Out of scope or handled differently: provider controls (Google Cloud, Cloudflare, GitHub, Resend) are accepted on the providers' public attestations, not tested. Organization-level program management (PM) controls sit outside the system baselines; CSF subcategories that map only to them take their category's average and are marked as derived.

## 3. Criteria (against what)
NIST CSF 2.0 (CSWP 29): six functions, 22 categories, current and target profiles, tiers.
NIST SP 800-53 Revision 5 controls and the SP 800-53B Moderate and High baselines.
FIPS 199 for security categorization.
NIST's CSF 2.0 to SP 800-53 Rev. 5.1.1 informative references, used to roll control results up to CSF subcategories.
Tucker's own published policies (security, AI assistant, card handling, data retention), where a control asks for a policy.

## 4. Categorization and baseline (before any testing)
FIPS 199: Confidentiality Moderate, Integrity Moderate, Availability Low. Overall Moderate by the high-water mark.
Baseline: Moderate selected (SP 800-53 PL-10) and tailored control by control (PL-11). Every not-applicable control has its reason recorded.

## 5. Roles and independence
Assessor and system owner: Michael Cunningham.
Independence: this is a first-party self-assessment. The assessor also designed and operates the system, so it is not independent. That limitation is stated in the report and raised as finding F-05, with a recommendation for an independent peer review and penetration test. On a client engagement the assessment team would have no part in building or running what it assesses.

## 6. Methods (how evidence is gathered)
The three SP 800-53A assessment methods, which match ISO 19011's document review, interview and observation:
Examine: configuration files, code, policies, scan reports and logs, in the repository and on the live system.
Interview: the system owner, on how each control actually operates.
Test: the automated test suite, live attack runs against the AI chatbot and independent external scans.
Evidence rule: a control is rated only on evidence that can be checked. What the owner says is a lead, confirmed by examining or testing.

## 7. Sampling
Most controls in this system are technical settings (a firewall rule, a database role, a header, a guardrail). Each is examined or tested directly, so there is nothing to sample: one setting is the whole population.
Controls that produce records over time (change approvals, alert reviews, scan results) were judged on the records available for the period. No statistical sampling was used.
On a client engagement, record-based controls would be sampled by how often the control runs, as a common rule of thumb: annual 1, quarterly 2, monthly 2 to 5, weekly 5 to 15, daily 20 to 40, many times a day 25 to 60. The sampling basis is written down, and an exception expands the sample before it becomes a finding.

## 8. Rating and scoring
Each control gets one result: Satisfied, Inherited, Partially satisfied, Other than satisfied (SP 800-53A terms) or Not applicable.
Scoring: Satisfied and Inherited count 100%, Partially satisfied 50%, Other than satisfied 0%; Not applicable is excluded.
Categories: Achieved (85% and above), Largely achieved (65 to 84%), Partially achieved (35 to 64%), Not achieved (below 35%).
Function tiers: Tier 3 Repeatable (85% and above), Tier 2 Risk Informed (60 to 84%), Tier 1 Partial (below 60%). Target: Tier 3 for every function.
Findings are rated High, Moderate or Low risk. Each is written as condition, criteria, cause, effect and recommendation, with a management response.

## 9. Engagement steps
1. Planning and scoping: objectives, scope, criteria, methods, roles (this plan).
2. Categorization: FIPS 199 and baseline selection and tailoring.
3. Evidence collection: examine documents, configuration and logs.
4. Interviews: the system owner.
5. Testing: test suite, attack runs, external scans.
6. Analysis: rate each control, roll up to CSF subcategories, categories and functions.
7. Findings: write each one with its criteria and evidence.
8. Management response: agree or disagree, with an owner and date.
9. Readout: report, control workbook and roadmap issued.
10. Follow-up: findings tracked to closure through the roadmap; closures verified by testing again.

## 10. Risks to the assessment and how they are handled
Not independent: stated up front in the report and raised as a finding (F-05).
Testing a live system: attack runs are capped by the site's own limits, and a separate staging environment exists for anything that could disrupt the live site.
Reliance on providers: inherited controls rest on the providers' published attestations (for Google Cloud, including its FedRAMP High authorization).
Point in time: results describe the system as assessed in 2026; continuous monitoring (nightly security report, real-time alerts, scanning on every change) covers the time between assessments.

## 11. Confidentiality
The system is a public demonstration and the report is published by design. On a client engagement, evidence, working papers and the report would be confidential to the client, shared only with the people the client names.

## 12. Deliverables
The NIST CSF 2.0 assessment report (21 pages): scope, categorization, results, current and target profile, findings, roadmap.
The control workbook: all 370 controls with result, test method, evidence and CSF mapping.
The quick CSF profile on the website.

## How this plan maps to an ISO 19011 audit plan
Objectives, scope and criteria: sections 1 to 3.
Audit methods and sampling: sections 6 and 7.
Roles, responsibilities and team competence: section 5.
Schedule and activities: section 9.
Risks to the audit: section 10.
Confidentiality: section 11.
Reporting and follow-up: sections 9 and 12.
