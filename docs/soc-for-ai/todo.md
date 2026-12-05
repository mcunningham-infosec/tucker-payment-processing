# SOC for AI: ideas on hold

From the review rounds. Nothing here is promised; each needs the owner's go-ahead.

## On hold (rated "super cool" by the round 5 reviewer)
- **Detection as code:** each signature in the attack library links to its line of code and its test, with a live
  "last fired" time from the past 24 hours.
- **Incident replay:** a play button in the incident drill-down that walks the attack step by step along its kill chain.

## Todo
- **False-positive ledger:** rules that were retired or tuned, with counts before and after (shows tuning discipline).
- **Albert's guardrail scorecard over time:** rejected notes by reason, day by day.
- **Export an incident** as a Sigma rule or STIX bundle.
- **Owner activity lane:** show the owner's own admin and SSH sessions as "authorized change" instead of leaving them out.
- **Coverage drift:** library techniques seen in the last day vs never seen.
- **Per-source latency sparklines** in the source-health strip.
- From round 1, dropped by the owner: "Ask Albert" (fixed questions) and a weekly executive report.
