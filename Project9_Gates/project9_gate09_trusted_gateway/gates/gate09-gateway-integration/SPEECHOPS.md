# SpeechOPS — Gate 09

**Objective:** Explain the edge authorization path in normal engineering language and demonstrate what the evidence actually proves.

## 90-second interview response

> We separated identity, policy and enforcement. Kong authenticates the caller. It forwards that identity to a Python policy enforcement point over a mutually authenticated TLS connection. The PEP asks OPA using a scoped credential. If OPA returns a verified explicit allow at the approved revision, the PEP invokes one predetermined backend operation. Otherwise it denies or fails closed. We generate the trace inside the PEP and correlate authorization with the independent backend receipt. We removed the legacy direct routes, tested spoofed headers and rotated a credential without changing its permissions. We keep the lab private because Gate 10 proves network isolation.

## Live demonstration

1. Draw client → Kong → PEP → OPA → PEP → backend.
2. Show a Falcon allow and Lindworm denial for Chewbacca. Explain 200 vs 403.
3. Explain missing/revoked key 401, invalid/unavailable policy 503, failed TLS handshake (often no HTTP response).
4. Show matching trace ID, PEP event and independent backend receipt.
5. Show that HK-47's valid key cannot become a privileged identity through spoofed headers.
6. Explain two distinct CAs and exclusive Kong client trust. Discuss key compromise and certificate rotation.
7. Explain why removing the legacy Ingress is different from preventing direct in-cluster network requests.

| Interview question | Essential answer |
|---|---|
| Why not trust X-Consumer-Username alone? | Anyone can fabricate a header; verify the sender through mTLS and authenticate the user at Kong. |
| Why not let Kong authorize everything? | It can authorize, but the lab centralizes operation-level policy in OPA and actual dispatch in PEP. |
| What if an AI agent says allow? | It cannot override deterministic policy. |
| Does TLS grant authorization? | No; transport identity and operation authorization are distinct. |
| Why two CAs? | Separate server trust from exclusive Kong client trust. |
| Why 18 receipts for 40 policy tests? | Only 18 combinations are authorized; 22 must not execute. |
| Why create a new trace? | A caller trace can be forged; server trace correlates records but is not authentication. |
| What if key rotation changes scope? | A defect; authentication secret and IAM policy are separate. |
| Does SHA-256 alone guarantee audit authenticity? | No; require independent retention or signing. |
| Is direct backend access impossible? | Not yet; Gate 10 implements and validates network isolation. |

## Assessment (100)

- Architecture and trust boundaries: 20
- Authentication, authorization and enforcement: 20
- mTLS verification, CA exclusivity and header rewrite: 20
- Test evidence, rotation and independent receipts: 25
- Failure behavior, residual risk and business value: 15

Pass ≥80 without a critical misconception (trusting arbitrary headers, disabling TLS verification, restoring direct routes, claiming network isolation is proven, or allowing AI to override denial).

**Business value:** Fewer unauthorized operations, less investigation time, traceability for auditors and credential rotation without changing privileges. Demonstrate engineering value, not vocabulary.
