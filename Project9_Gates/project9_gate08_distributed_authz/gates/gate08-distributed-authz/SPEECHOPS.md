# SpeechOPS — Gate 08: Distributed Authorization

## 30-second response

I integrated a Kubernetes Python Policy Enforcement Point with a real replicated OPA PDP and two backend Services. HTTPX reuses bounded connections, verifies OPA TLS and validates a decision envelope containing the Boolean, policy revision and authoritative trace. If OPA denies or is unavailable, we never invoke the backend. We tested the independent 40-case matrix, an approved controlled outage and recovery, correlating backend receipts to authorization traces. The external PEP remains locked until verified Kong identity is implemented.

## 90-second engineering response

In distributed authorization, a successful HTTP status from OPA is not equivalent to authorization. The response could be false, undefined, malformed, or come from an unexpected revision. Our OPA rule returns the decision, revision and trace in the same query; Pydantic validates the exact response and a policy mismatch fails closed. HTTPX uses a reusable client with bounded timeouts, verifies TLS against our trust root, and does not retry decisions or mutations. The backend target comes from a fixed, reviewed map. An explicit allow permits one dispatch; a receipt has to match the operation and trace. An ambiguous backend timeout produces an unknown effect, not an automatic retry. We compare actual backend logs with the probe matrix. In the controlled lab outage we removed both OPA replicas, tested 503 responses with zero dispatch and restored both replicas before proving recovery. The test process has fixed classroom identities and no listener; real gateway trust and bypass prevention follow.

## Whiteboard (3–5 minutes)

Draw Kong, PEP, OPA Service and replicas, Falcon and Lindworm. Mark Kong-to-PEP as Gate 09. Mark the private test process and the two actual transports. Walk through a permitted read, a denied delete and an unavailable OPA. Show the single decision envelope. Distinguish policy decision from execution receipt and discuss the business value of independently observed evidence.

## Questions

| Question | Good answer |
|---|---|
| Why HTTPX clients instead of one new connection per request? | Connection reuse reduces handshake overhead; bound pools and timeouts. |
| Does HTTP 200 from OPA mean permission? | No. Strict validated explicit true plus expected revision and trace. |
| Why use one decision envelope? | Avoid misattributing a decision to a revision fetched separately from a different replica. |
| What is 403 vs 503? | Explicitly not entitled vs cannot establish authorization. Both stop execution. |
| Why distinguish 504 from 503? | Backend was attempted after authorization; effect may be unknown. |
| Why no automatic mutation retry? | Could duplicate state-changing operation. Need idempotency/reconciliation. |
| Why verify CA and hostname? | Encrypt traffic and authenticate the expected PDP endpoint; encryption alone is not identity. |
| What does backend receipt matching demonstrate? | Specific traces correlate decision and execution evidence; not universal bypass proof. |
| Why keep PEP locked? | Caller headers are not identity proof; Gate 09 establishes provenance. |
| How could an AI agent be useful? | Alert on policy failures, help prioritize analysis or suggest changes; no authority to approve requests. |
| What happened when both OPA replicas stopped? | In the lab, previously allowed operations should yield 503, zero dispatch; after restore they resume. Say what you actually observed. |

## CISO response

The architecture prevents uncertain authorization from becoming unauthorized access. It does trade a degree of availability for access-control assurance. Separating these components enables scaling and security ownership, while a tested failure/recovery procedure and trace-based evidence give auditors and incident responders a concrete way to assess particular operations.

## Evidence rubric

Score each 0 (not demonstrated), 1 (partial), 2 (clear and supported).

- Explain service boundaries and identity lock.
- Explain TLS validation and the revision envelope.
- Explain 403, 503, 502/504 and no retry.
- Demonstrate baseline 18/22 and actual receipts.
- Demonstrate approved outage and recovery, with final evidence.
- Discuss availability tradeoffs and limits of the lab.
- Describe an implementation improvement and concrete business value.

Recommended 12/14 with no zero on fail-closed or identity boundary. Never claim a test that you did not perform. Instructor approval independent of the scripts.
