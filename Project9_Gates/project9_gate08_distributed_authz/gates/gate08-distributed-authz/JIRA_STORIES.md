# Gate 08 — Jira implementation stories (Epic KONG-9)

These are the six student implementation stories prepared for the existing epic. At delivery they have not been created in Jira because the connector rejected issue-type selection and the browser fallback required sign-in. Use jira-gate08-stories.csv or create them individually, check for duplicates first, and verify that all are Stories under KONG-9. No story is Done until instructor acceptance.

| Story | Acceptance criteria |
|---|---|
| Publish atomic OPA decision and revision envelope | New immutable release preserves IAM v3 and original policies. Exact authenticated POST document returns Boolean, revision, trace; strict compile and Gate 06 plus new envelope/API regression pass. |
| Implement bounded HTTPX policy and backend adapters | Reusable clients, pinned trust root and hostname, fixed routes, bounded timeouts and size, no proxy/redirect/retry/cache; malformed or wrong revision fails closed, receipts independently validated. |
| Upgrade private locked PEP and scoped credential | Distinct reviewed runtime and probe image digests; no test module in runtime image. Tokenless hardened Pods; private ClusterIP, scoped immutable secret. Spoofed identity rejected. |
| Prove distributed authorization against real services | Baseline 40 cases: exactly 18 permitted with one matching receipt each; 22 denied with zero dispatch. Independent trace and Pod UID correlation. |
| Exercise approved OPA outage and recovery | Isolated, approved stopped-PDP exercise: zero endpoints, four 503 and no dispatch; restore two replicas, four successful reads and correlated receipts. |
| Validate delivery, controlled k6 smoke and SpeechOPS | Sequential evidence PASS, report and SHA-256 integrity, instructor approval, bounded optional locked-service smoke and controlled cleanup. Explain availability vs security. |
