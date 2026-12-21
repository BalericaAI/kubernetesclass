# Gate 04 — SpeechOPS

Start with a 60-second explanation, then defend it with the actual lab
evidence. Do not memorize AI-generated answers.

| Interview question | A strong answer demonstrates |
|---|---|
| What is mTLS? | Both peers verify certificates and proof of private-key possession, not just server TLS. |
| Why does the client verify hostname? | A valid cert from the trusted root might identify a different service. SAN/hostname binds intended server. |
| Why request a clientAuth EKU? | A serverAuth cert is not necessarily valid for client authentication. Purpose constraints matter. |
| Why is validating the chain insufficient? | Shared roots can sign multiple roles; enforce allowed issuer and approved identity/serial in this lab. |
| Does certificate authentication authorize tool invocation? | No. Verify identity; then independent policy determines permitted operations. |
| Why private ClusterIP? | No direct public exposure; intended callers run within private network; not network authorization by itself. |
| Why map Service port 443 to Pod 8443? | Conventional HTTPS client port without privileged root binding in the container. |
| Why TLS 1.3 only? | Narrow intended protocol profile; explicit rejection test, no downgrade fallback. |
| What are NGINX 495 and 496? | Internal certificate invalid/missing codes that may be translated to HTTP 403; TCP establishment alone proves nothing. |
| How did you test expiration? | Genuine prior trusted leaf, natural expiry, fresh positive cert, exact expiry reason and no upstream. |
| Why not curl -k? | Disables server identity protection and destroys the evidence. |
| Why strip caller identity headers? | The caller can forge them; Gate05 will establish trusted upstream identity and scoped forwarding. |
| What is the difference between NetworkPolicy and mTLS? | Connection path permission versus verified peer identity; both are required. |
| Explain gateway's allowed flow to MCP. | Fixed private upstream and Host, required protocol headers, no caller-chosen routes; plaintext until Gate05. |
| Why disable retries? | A non-idempotent tool call may have completed even when its response was lost. |
| Why no long-lived TLS sessions? | Bootstrap uses fresh connections; rekey/expiry may not affect an existing TLS connection. |
| How do you demonstrate a blocked request never reached MCP? | Match gateway case ID, verification/deny status and absent upstream status; handshake rejects may have no HTTP log. |
| Is the static serial allowlist dynamic authorization? | No. Role-bound lab credential; Gate08 needs secure enrollment and lifecycle. |
| Are your logs compliance evidence? | Actual correlated sanitized observations, hash and human signoff; not automatically audit certification. |
| What remains unprotected at Gate04? | Gateway→MCP transport plaintext, dynamic identity, OAuth, per-tool policy, revocation/automation; next Gates. |

## Whiteboard drill

Draw client → gateway → MCP → Falcon/Lindworm, mark encrypted versus
plaintext hops, verify directions, ports and namespaces. Describe exactly
where you would add the second mTLS hop and where OPA will sit. Show
one successful and one failed request's log/receipt chain.

## Interview summary

"I implemented a private NGINX gateway on GKE with TLS 1.3, mandatory
client certificates, independently verified server hostname, constrained
PKI identity, restricted non-root workloads and default-deny network
policies. I exercised the real MCP protocol through the gateway and
tested certificate and direct-network rejection paths. I correlated
gateway and application evidence without logging private keys. I know
that TLS authentication is not application authorization, and that the
upstream HTTP hop requires independent protection."

Only use past tense after completing live verification.
