# Gate 06 — SpeechOPS: IAM Data and the Chopper Problem

## 90-second recruiter response

"In my Kubernetes security lab, I redesigned static authorization into data-driven IAM. OPA Rego holds the rules for operator and auditor permissions. A versioned JSON entitlement document defines each identity's role per kingdom. Pydantic v2 validates strict types, permitted role names, scope and schema before creating an immutable release. I proved this with an independent forty-case test matrix and a controlled joiner/mover/leaver-style change. Chopper was a Falcon operator and Lindworm auditor. Removing only his Lindworm entitlement changed exactly two decisions, while thirty-eight remained unchanged and the policy code was identical. I tested both private OPA replicas and recorded exact release and Pod identities. I distinguish policy decision evidence from real backend enforcement; the PEP is our next stage. Restoring a revoked privilege requires separate approval."

Adapt the explanation to actual completed evidence; don't claim live validation or compliance certification from reading files.

## Ten instructor/interview questions

1. **Why should IAM assignments not be embedded in business logic?** Updating a user should change reviewed data, not the authorization algorithm.
2. **Does authentication make you an operator?** No. Trusted identity is mapped to a scoped role; verified identity isn't proof of privilege.
3. **What does Chopper's assignment mean?** Falcon operator; Lindworm auditor; no delete privileges anywhere.
4. **What happens when Chopper leaves Lindworm?** Remove that one binding; read/status denied, Falcon unchanged. Show version 1/2 and exact two decision changes.
5. **Why use strict Pydantic rather than just json.loads?** Parsing syntax isn't schema validation. Strict types and allowed role/scope prevent invalid data activation; duplicate-key rejection is an additional check in the JSON loader.
6. **Can a valid JSON assignment still violate company policy?** Yes. Pydantic validates shape, not entitlement approval. Independent review and expected matrix are necessary.
7. **How do you prove revocation on both replicas?** Per-Pod HTTPS decision checks with exact revision and UIDs, and ready EndpointSlice set; not just repeated calls to load-balanced Service.
8. **Why has restoration a new version?** A new grant is a distinct event requiring review; monotonically versioned snapshots record provenance.
9. **Why not automatically roll back from revoked to baseline?** It regrants revoked access. Emergency lab rollback to Gate 05 denies Chopper entirely; verify and obtain approval.
10. **What would be your architecture if 1000 employees need this?** Use a trusted identity-to-subject mapping, reviewed entitlement data pipeline, schema versioning, policy tests, safe distribution/activation, bounded cached decisions and revocation propagation; don't assume this small lab is production-ready.

## Whiteboard drill (5 minutes)

Draw identity provider/Kong, future PEP, OPA PDP, IAM data and Rego. Highlight that only data changes across Gate 06 releases, and show decision inputs without any untrusted role claim. Explain which component prevents backend dispatch in Gate 07.

## Rubric (100 points)

| Skill | Points |
|---|---:|
| Separating authentication, authorization, entitlement data and policy | 20 |
| Scoped least privilege and Chopper revocation explanation | 20 |
| Strict Pydantic and independent test evidence | 20 |
| Monotonic releases, both replicas and safe recovery | 20 |
| Plain-language company value and accurate limits | 20 |

Pass >= 80/100. Any claim that a caller's self-reported role is trusted, an OPA allow is itself backend enforcement, or a revoked privilege may be automatically restored requires correction and reassessment.

## Stretch exercise (reviewed local development only)

Propose a new contractor, temporary identity, or third resource. Explain which change is data-only and which requires changes to the policy/resource vocabulary and independent test fixtures. Write expected decisions first. Never deploy a new grant into the approved Gate 06 baseline without review. Consider a joiner/mover/leaver ticket or audit event consumed later by an observer agent; the agent should not self-authorize the change.
