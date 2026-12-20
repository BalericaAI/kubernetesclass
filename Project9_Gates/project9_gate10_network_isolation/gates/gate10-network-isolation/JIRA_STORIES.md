# Gate 10 — Jira stories (KONG-11)

| Story | Acceptance criteria |
|---|---|
| G10-S01 Review CNI, namespaces and approved traffic paths | Accepted Gate 09, supported CNI, exact Kong and workload selectors, standard DNS, dedicated namespaces, preflight PASS and human approval. |
| G10-S02 Implement default deny and exact application policies | Four default-deny, seven directional application rules, one DNS rule, paired ingress/egress, no broad peers, twelve total. |
| G10-S03 Establish independent network baseline | Tokenless Chopper/rogue-ops probes, all twenty paths reachable before policy install, same healthy approved targets. |
| G10-S04 Install and prove network isolation | Twelve live policies, four allowed and sixteen blocked logical cases, Service and Pod IPs, no unexpected additive policy. |
| G10-S05 Preserve application and OPA protections | Forty edge authorization checks, eighteen receipts, required DNS and nine OPA admin GET denials, stable runtime. |
| G10-S06 Retain evidence and complete cleanup | JSON/Markdown/JUnit/SHA256, approved phase chain, no unexpected events, remove only temporary probes and retain policies. |
| G10-S07 Complete SpeechOPS and Gate 11 handoff | ≥80 without critical misconceptions; distinguish CNI/RBAC/authorization, explain scope and limits, reviewer approves. |

All are Story issue type under KONG-11, initially open. Labels: project9, gate10, security. CSV is a portable import aid; map parent and review before creating.
