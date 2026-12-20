# SpeechOPS — Gate 07: The policy stops at the door

## 30-second interview response

I designed a Python Policy Enforcement Point for a Kubernetes API platform. Kong handles authentication, OPA evaluates scoped IAM permissions and the PEP validates the request and enforces the decision before invoking a fixed backend route. It fails closed on missing identity, invalid decisions or timeouts. I proved the 40-case policy baseline with independent test doubles, including zero backend invocations for all denied requests. I deployed the PEP in a locked state pending the integration of verified upstream identity and transport; readiness is not authorization readiness.

## 90-second engineering response

Our problem was not another IAM dashboard. We needed to ensure an authorization decision actually prevented execution. We separated authentication, decision, enforcement and execution. The PEP derives the operation from a fixed method/path registry, uses strict Pydantic schemas, establishes an authoritative trace ID and accepts only an explicit Boolean decision from an approved policy revision. The request does not contain a caller-selected role or backend URL. A false decision returns 403 without invoking the backend; a missing or malformed response returns 503, also with no invocation. A verified allow permits one dispatch, and a backend receipt must match that trace and operation. We do not retry on ambiguous failures. Our baseline had 18 allows and 22 denials across four principals, two resources and five operations. The tests instrument the dispatch boundary, not just the HTTP status. The private locked deployment proves health and fail-closed rejection with a separate Kubernetes probe. End-to-end distributed authorization and direct-access prevention are explicitly later gates.

## Whiteboard demonstration (three minutes)

Draw the planned path:

    Caller -> Kong -> PEP -> OPA for decision
                      |
                      +-> Falcon or Lindworm ONLY after verified allow

Mark Gate 07's actual deployment as LOCKED. Explain the 40-case matrix, show an operator vs auditor, then describe what happens if OPA is unavailable. Explain why a backend operation timeout is an unknown execution outcome. Show one correlated rejection and the final report. Do not claim live allowed requests were demonstrated in Gate 07.

## Interview questions

| Question | What a good answer includes |
|---|---|
| PDP vs PEP? | Decision vs enforcement; independent responsibilities. |
| Why not let an AI agent make access decisions? | Non-determinism, prompt injection, audit and repeatability; agents may advise, not authorize. |
| Why fail closed? | Inability to authorize is not permission. |
| Why aren't 200 and 403 enough evidence? | Need independent execution counters and trace-correlated receipts. |
| Is ClusterIP sufficient? | No; trusted identity, routing isolation and policy enforcement matter. |
| What if someone spoofs Kong identity headers? | No trust in a header alone; trusted ingress provenance and header handling must be established. |
| What if a POST times out after allow? | Execution may already have happened; no blind retry. |
| Does Pydantic replace OPA? | No: it validates shape/types; OPA determines entitlement. |
| Why track policy revision? | Reproducibility, drift detection, incident investigation; revision provenance must actually be established. |
| Is the PEP Ready? | The process can answer health checks; execution remains disabled at this gate. |

## Business explanation for a CISO or manager

This design reduces the chance that a person performs an unauthorized operation and makes access decisions easier to investigate. Identity, entitlements and control evidence are separated so the organization can manage permissions without editing each business application. Testing denied requests at the actual execution boundary is more informative than a screenshot of a policy saying "deny."

## Student evidence and rubric

- [ ] Draw the boundaries and identify the unresolved trust boundary.
- [ ] Explain 403 vs 503 vs 504 and the no-retry rule.
- [ ] Show strict request and PDP response schemas.
- [ ] Demonstrate one allow and one deny **locally**, including backend-spy count.
- [ ] Show a real locked Service rejection and correlated sanitized event.
- [ ] Explain why the Gate 08–10 work remains necessary.
- [ ] State one company use case and business benefit.

Score each: 0 not demonstrated, 1 partial, 2 clear and technically correct. Recommended minimum 12/14 with no zero on fail-closed semantics or identity trust. Instructor records approval separately from automated evidence.
