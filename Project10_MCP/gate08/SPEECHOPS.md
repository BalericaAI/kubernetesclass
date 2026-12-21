# Gate08 SpeechOPS — Ephemeral PKI and actual rekey

## 30-second recruiter answer

"I implemented automated rekeying for two Kubernetes AI clients accessing MCP. Each workload uses its own restricted OpenBao enrollment, locally generates a new P-384 key and CSR every 300 seconds, and receives a seven-minute certificate. It validates the new pair and atomically switches it, then establishes a fresh mTLS connection. The identity stays stable while the public-key hash changes. MCP verifies the authenticated gateway, exact client profile, signed CRL, OAuth subject and OPA permission. The live validator correlates issued certificates with actual TLS and backend receipts."

## 90-second engineer answer

"Gate07 pinned static client leaves; Gate08 replaces that edge pin with CA-verified short-lived identity enrollment, not blanket CA trust. Both clients have independent PKI roles restricted to their exact names, and only CSR signing is allowed. Runtime private keys never leave their pods. Each seven-minute cert has a planned two-minute overlap, but an old cert is denied on expiry or revocation. We require four generations for each client and record signature-verified OpenBao records and actual SPKI transitions every five minutes. NGINX verifies the original client TLS handshake and forwards the public leaf only across a separate pinned mTLS connection to MCP. MCP checks the full signed CRL on every request; failure to obtain a valid CRL denies before OPA and dispatch. OAuth identity and OPA grants remain unchanged. We deliberately revoke one unexpired old Falcon leaf, simulate issuer path failure and recover with a new key. No LLM controls security acceptance. The automated rotation scope is the edge client keys; the other six infrastructure certificates are refreshed once for the exercise."

## Interview questions

| Question | Student should answer |
|---|---|
| Renewal vs rotation? | Renewal can keep the same public key; rekey requires a completely new private/public pair. |
| How can you prove the key changed? | SHA256 of DER SPKI, independent issuer records, unique serials and actual new TLS handshakes. Different serial alone is insufficient. |
| Why a 7m cert with a 5m rotation interval? | Two-minute planned overlap permits validated switching and controlled draining; expiry and revocation still bound acceptance. |
| Where is the private key made? | In workload private memory-backed storage; OpenBao receives the CSR and sends only the signed public cert/chain. |
| Why not use a CronJob that overwrites files? | Separate writes can expose mismatched pairs. Publish validated paired generation atomically and load new contexts. |
| How can identity remain stable across certificate changes? | Certificate exact signer/subject/SAN/profile and independent OAuth enrollment; OPA authorizes stable identity, not serial. |
| Why per-request CRL? | Verify revocation rather than relying on expiration; signed complete CRL, no stale cached result. Trade-off: issuer availability affects requests. |
| What is the difference between 403 and 503? | Revoked/invalid leaf is a deny; unavailable revocation evidence is an indeterminate check handled fail closed. |
| What happens if the signer is unavailable? | No newly installed leaf, never re-use key as a pretend rotation. In this lab the bounded Job fails closed; recovery generates a fresh key. |
| Why not rotate CA keys every 5m? | CA trust anchors are different from leaf credentials; trust distribution, rollover ceremony, dependents and revocation must be separately governed. |
| Is every credential now five minutes? | No. Two edge clients rotate; gateway/upstream/MCP/Keycloak/OPA/PDP-client refresh once with 30m certs. Production rollout needs separate coordination. |
| Does this prove FedRAMP compliance? | No. It supplies auditable control evidence, within the measured lab scope; other controls and independent review are required. |

Demonstration: show old/new issuer records, two SPKI values, one allowed current key, one expired or revoked old key, one exact 503 and the recovered new key. Explain why the same OAuth subject still cannot cross kingdoms. Never display credentials or private material.

Student stretch exercise: calculate request rate (12 issuances per hour per identity; 1,000 identities = 12,000/hour), then discuss OpenBao capacity, jitter, backpressure, audit storage and HA. Do not change the required five-minute schedule in the original acceptance run.
