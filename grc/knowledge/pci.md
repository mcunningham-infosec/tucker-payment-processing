# Audit method: PCI DSS v4.0.1 (in Report on Compliance format)

Scope first: map where account data is collected, transmitted, stored and displayed; the cardholder data environment
(CDE) and everything connected to it is in scope. Then test each defined requirement by the PCI DSS testing methods
(examine, interview, observe/test) and give it one ROC result. A compensating control needs a compensating control
worksheet (constraint, objective, identified risk, the controls, validation, maintenance). Requirements that depend on a
QSA or an Approved Scanning Vendor can't be In Place without one. Gaps go into a remediation plan sequenced with the
PCI DSS Prioritized Approach, summarized as Part 4 of the Attestation of Compliance.

## Rubric for one defined requirement (ROC result values)
- In Place: the requirement is met as written, with evidence it operates for the period.
- In Place with CCW: met through a compensating control that meets the intent and rigor of the requirement, documented in a worksheet and itself evidenced.
- Not Applicable: doesn't apply to this environment, with the reason recorded (and verified).
- Not Tested: not tested in this assessment (excluded from scoring).
- Not in Place: not met, or met only in part. PCI has no "partially": partial is Not in Place.
Overall: Compliant only if every requirement is In Place, In Place with CCW or Not Applicable; otherwise Non-Compliant
with a Part 4 action plan.
