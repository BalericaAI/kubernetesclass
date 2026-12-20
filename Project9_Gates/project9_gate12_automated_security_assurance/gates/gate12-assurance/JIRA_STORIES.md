# Gate 12 — Jira backlog (KONG-13)

| Story | Acceptance criteria |
|---|---|
| G12-S01 Freeze reviewed assurance scope and evidence chain | Gate 01–11 accepted chain, independently reviewed manifest hash, exact source/config/plan, verified exclusive lab, approval reference. |
| G12-S02 Implement modular deterministic checks | Ten invariants, stable required IDs, Pydantic checks, explicit PASS/FAIL/INCONCLUSIVE, no skipped test treated as pass. |
| G12-S03 Re-run authorization and TLS regression | 58/40/58 scenario sequence, independent 18 receipts each, 45/40/45 trace findings, TLS/upstream and OPA management denial tests. |
| G12-S04 Verify isolation and drift | Live 20-case CNI matrix, positive controls and exact policy/selector/UID inventory, explicit opt-in probes, no unsafe policy changes. |
| G12-S05 Verify persistence and controlled recovery | Prior Gate 08 fail-closed proof and local malformed responses; approved observer-only replacement, same PVC/store/hash continuity, probes removed. |
| G12-S06 Publish local-only CI and evidence reports | Offline test runner, pinned OPA, no cloud credentials, JSON/Markdown/JUnit/checksum, trusted digest verification and actual sample counts. |
| G12-S07 Complete final acceptance and SpeechOPS | All linked phases pass, reviewed evidence/signoff, score ≥80 with no critical misconceptions, limits and safe teardown explained. |

CSV contains proposed stories under KONG-13. Confirm parent key and check for duplicates before Jira import; do not mark completed before mandatory evidence and sign-off.
