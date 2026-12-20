# Gate 11 — Jira backlog (KONG-12)

| Story | Acceptance criteria |
|---|---|
| G11-S01 Review scope and evidence contracts | Accepted Gate 10 chain; distinct live, historical and synthetic provenance; explicit storage and API/RBAC review; preflight PASS. |
| G11-S02 Build the verified read-only collector | Named-Pod GET and pods/log, short-lived token, verified API TLS, no listener or mutation; reject source UID change and stale or incomplete data. |
| G11-S03 Persist deduplicated telemetry | One writer, PVC, bounded SQLite, checksums, config binding, atomic snapshots and explicit capacity behavior. |
| G11-S04 Correlate security signals | Deterministic trace/revision/receipt matching; exercise deny, spoof, outage, bypass, drift, unknown and missing evidence with accurate provenance. |
| G11-S05 Validate live telemetry through Kong | Five Chopper operations, two receipts, three denials, independent log proof, sampled negative RBAC, intact Gate 10 controls. |
| G11-S06 Demonstrate evidence resilience | Approved observer-only Pod replacement; new Pod UID, same PVC/store and retained record digests; repeat live tests; final PASS. |
| G11-S07 Govern advisory and complete SpeechOPS | Optional bounded Pydantic/LangGraph/Vertex advisory sends taxonomy counts only; no actions; final report/hash review, ≥80/100, instructor approval and Gate 12 handoff. |

Stories are proposed additions under the existing epic. The CSV uses Jira's Story issue type and Parent key for an administrator's reviewed import; map Labels per the local import configuration, and check for duplicates first. Do not mark stories Done until corresponding evidence and human acceptance exist.
