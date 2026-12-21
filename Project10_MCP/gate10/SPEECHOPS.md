# Gate10 — SpeechOPS

## 30-second recruiter pitch

"I built a threat model for a Kubernetes MCP security platform. I mapped trust boundaries to STRIDE and OWASP LLM risks, then tested certificate spoofing, invalid OAuth tokens, cross-tenant tool abuse and fail-closed authorization. For the live lab I correlated actual gateway, MCP and backend receipts to demonstrate that unauthorized requests never executed. The model is not the security authority; deterministic policy decides access."

Use past tense only after completing the corresponding live checks.

## 90-second engineer explanation

"We separate network reachability, transport trust, authenticated identity, tool authorization and execution. Falcon and Lindworm use separate enrollment credentials and OAuth clients. NGINX checks mTLS, MCP verifies the upstream peer plus the forwarded leaf and signed CRL, then verifies JWTs and asks OPA about the specific principal, tool and resource. Our adversarial suite exercises actual middleware and dispatcher with local signed fixtures, including dependency failures and malicious model proposals. In GKE we use finite per-actor Jobs and test own-kingdom allow, cross-kingdom deny, missing/malformed tokens and direct Service/Pod-IP bypass. The independent validator compares the actual request IDs and decision IDs against backend receipts and verifies none exist for rejected operations. We distinguish fixture tests, fresh cluster evidence, historical gate evidence, and residual risks. We do not claim that this proves an LLM can never be prompt-injected or that the system is certified."

| Interview question | Answer points |
|---|---|
| What is a threat model? | Assets, actors, boundaries, threats, controls, residual risks and proof. |
| STRIDE vs OWASP LLM? | System threat categories vs AI application risk categories; complementary frameworks. |
| Is mTLS enough? | Authenticates peer; does not authorize every tool or resource. |
| JWT valid but wrong certificate? | Deny; token identity and certificate SAN must match. Not leaf-bound RFC 8705. |
| What if OPA is offline? | Deny before dispatch; reliability tradeoff. |
| What if CRL is stale? | Reject; cannot establish current revocation status. |
| How do you test prompt injection without a model? | Test enforcement of hypothesized hostile tool proposals; model attack resistance requires separate tests. |
| What is SSRF? | Misuse of server-side requests to reach unintended destinations; our fixed routes, schema and egress constrain proposals. |
| Why a successful HTTP response can be a denial? | MCP JSON-RPC can return HTTP 200 with tool isError=true; inspect semantic outcome. |
| How do you prove no execution? | Verify rejection, exact decision/dispatch/receipt inventory, backend logs, and positive control. |
| Does a hash guarantee trusted evidence? | No. Change detection only; signing, protected retention, trusted collection needed. |
| Can Gemini change an OPA decision? | No. AI can summarize and recommend; deterministic controls enforce. |

## Demo (five minutes)

1. Draw three trust boundaries without AI assistance.
2. Explain F20 (indirect injection-shaped unauthorized proposal), F25 (malformed OPA), F09 (revocation).
3. Show fixture PASS and explain why it is not GKE proof.
4. Show actual live trace IDs and 4 authorized receipts; explain why denial produced no receipt.
5. Name a deferred threat and proposed next test. Explain where it sits in architecture.
