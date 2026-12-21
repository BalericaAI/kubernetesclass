# Gate05 — Jira stories

Epic: [KONG-60 Trusted Upstream Communication](https://theowaf.atlassian.net/browse/KONG-60)

| Story | Deliverable | Acceptance |
|---|---|---|
| [KONG-92](https://theowaf.atlassian.net/browse/KONG-92) | PKI profiles and independent leaf keys | Five distinct P-384 pairs, exact issuer/SAN/EKU, scoped signing |
| [KONG-93](https://theowaf.atlassian.net/browse/KONG-93) | Gateway upstream TLS and server identity | Correct SNI, TLS1.3, certificate verification, no plaintext |
| [KONG-94](https://theowaf.atlassian.net/browse/KONG-94) | MCP peer binding and forwarded identity | Actual transport peer and strict identity contract, other peer denied |
| [KONG-95](https://theowaf.atlassian.net/browse/KONG-95) | Segmentation and controlled bypass tests | 8080 closed, direct test rules removed, negatives and positives |
| [KONG-96](https://theowaf.atlassian.net/browse/KONG-96) | Live evidence and cross-hop telemetry | Four joined receipts and two denials, live PASS + SHA256 |
| [KONG-97](https://theowaf.atlassian.net/browse/KONG-97) | SpeechOPS, Claude Code and promotion | Student explains individually, source review, evidence and cleanup |

Keep open until actual student deployment, live PASS, instructor signoff. Sanitized summaries only, no tokens, key, raw Secret, local config or private evidence.
