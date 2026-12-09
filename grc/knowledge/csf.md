# Audit method: NIST CSF 2.0 with SP 800-53 Rev. 5

Scope and categorize (FIPS 199, high-water mark) -> select the baseline -> test each SP 800-53 control by
Examine / Interview / Test (SP 800-53A) -> rate each control -> roll up to CSF subcategories (mapped controls),
categories and functions -> current vs target profile and tier -> findings as Condition / Criteria / Cause /
Effect / Recommendation -> POA&M.

## Rubric for one SP 800-53 control
- Satisfied: designed AND operating, with current evidence for both.
- Inherited: the provider operates it, its attestation covers it, and TPP's part of the shared responsibility is done.
- Partially satisfied: designed but with gaps in coverage or operation, or operating without the records that prove it.
- Other than satisfied: missing, or not operating.
- Not applicable: outside the system boundary or baseline, with the reason recorded.
Scores: Satisfied/Inherited 100%, Partially 50%, Other than satisfied 0%, N/A excluded. Functions: Tier 1 below 60%,
Tier 2 60-84%, Tier 3 85%+.
