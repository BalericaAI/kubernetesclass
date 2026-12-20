# Gate 09 — Jira stories (KONG-10)

| Story | Acceptance criteria |
|---|---|
| G09-S01 Review trusted Kong-to-PEP identity boundary | Approved Gate 08 evidence; compatible KIC, exclusive CA roots, reviewed exact TLS SNI, pinned image, preflight PASS and review. |
| G09-S02 Implement authenticated PEP runtime | mTLS only, no caller IP trust, validated canonical identity, no plaintext or duplicate identity; local tests pass. |
| G09-S03 Cut over Kong gateway routes | Remove exact direct routes first, review KIC sync and alternative routes, private target uses key-auth and verified upstream mTLS. |
| G09-S04 Execute edge authorization and spoof regression | 40 policy cases: 18 allowed/22 denied. Additional auth/routing tests pass, 58 baseline cases, zero unexpected dispatch. |
| G09-S05 Rotate credentials without changing permissions | Chewbacca v3 active, v2 rejected on both kingdoms; Chopper active; final 60 cases, 18 receipts; retire old Secret after approval. |
| G09-S06 Correlate logs and collect evidence | PEP and independent receipt trace IDs match; runtime stable; JSON, Markdown, JUnit and SHA-256 evidence. |
| G09-S07 Complete SpeechOPS and Gate 10 handoff | ≥80 without critical misconception; instructor approval and residual risk documented. |

All are Story issue type under KONG-10, initially open. Labels: project9, gate09, security. CSV is a portable backlog aid; map Parent to the epic at import and review before creating.
