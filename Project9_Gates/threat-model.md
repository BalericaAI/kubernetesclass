# Project 9 — Threat Model
## Two Kingdoms, One Law

**Daneel Center of Cloud, AI & DevOps — Kubernetes Security Engineering**

| Attribute | Value |
|---|---|
| Document | `threat-model.md` |
| Version | 1.0 — proposed threat model |
| Date | 18 December 2026 |
| Jira | [KONG-1 — Architecture Freeze and Project Foundation](https://theowaf.atlassian.net/browse/KONG-1) |
| System | Project9_OPA_Runtime |
| Baseline | [architecture.md](architecture.md), [directory.md](directory.md), [README.md](README.md) |
| Assessment status | Design review; risks and controls are proposed; no deployed controls have been assessed |
| Review owners | Instructor (risk/sign-off), student (implementation, testing and evidence) |

> This document is a threat model, not a vulnerability scan, penetration-test report, production authorization, or compliance attestation. The test scenarios apply only to synthetic data and the assigned disposable/isolated student lab. A threat being listed does not mean it has been exploited; a control being listed does not mean it has been implemented.

---

## 1. Why are we threat modeling?

Imagine that you own Falcon. Malgus owns Lindworm. You both received legitimate credentials, but you should not have the same permissions everywhere.

The security team needs to answer questions before deployment:

- What are we protecting?
- Who or what could misuse it?
- Where does trust change?
- What could go wrong?
- What control prevents or detects it?
- What evidence proves the control works?
- What risk remains even after the control works?

A threat model is simply the structured process of answering those questions while the architecture is still being designed.

The business does not care that you installed OPA if a customer can bypass it. It cares that an unauthorized operation cannot be performed and that the security team can demonstrate why.

### Business impact

In a real company, unauthorized operations could produce service interruptions, unauthorized changes, disclosure of protected information, increased operating costs, incident response effort, and unreliable audit evidence. Here the business operations are deliberately simulated. Students study the failure modes without modifying real infrastructure or customer systems.

### Security objectives

1. Only authenticated consumers enter the approved application path.
2. Permissions remain scoped to the intended resource and operation.
3. Only an explicit valid authorization decision permits dispatch.
4. Alternative traffic paths cannot bypass application authorization within the defined ordinary-workload threat model.
5. Policies and identity data are controlled and traceable.
6. The system fails closed when the policy decision is unavailable or indeterminate.
7. Evidence is sufficient to distinguish authorization from execution.
8. AI remains advisory and cannot override policy or execute protected operations.

## 2. Scope and assumptions

### In scope

- Client HTTPS access to the existing Kong Gateway.
- Kong consumer identity propagation and route lifecycle.
- FastAPI/Pydantic enforcement service in `ops`.
- OPA runtime and policy/IAM distribution in `policy-system`.
- Falcon and Lindworm synthetic backend applications.
- Kubernetes namespaces, service accounts, RBAC, admission policy and network isolation.
- Controlled telemetry, correlation, evidence persistence and integrity.
- Test tooling, policy revisions, dependencies, and safe lab recovery.
- Optional read-only AI analysis in Gate 11.

### Out of scope

- Real cloud administration, shell execution, customer data, actual destructive operations, or testing unrelated environments.
- Building a complete enterprise identity provider, a commercial SIEM, a production WAF, or a certified compliance platform.
- Proving resistance to a malicious cluster administrator, compromised Kubernetes control plane or compromised node using ordinary NetworkPolicy alone. These are explicit residual risks and require separate platform controls.
- Production-grade multi-region availability, global exactly-once execution, enterprise PKI, or comprehensive DDoS protection.

### Assumptions that must be checked

| ID | Assumption | How to validate |
|---|---|---|
| A-01 | Assigned GCP/GKE environment is isolated and authorized | Gate 01 context, ownership and environment preflight |
| A-02 | Existing Kong and Gatekeeper configurations are understood | Gate 01 inventory; no blind reinstallation |
| A-03 | CNI enforces NetworkPolicy and real DNS behavior is known | Gate 01 discovery; Gate 10 data-plane proof |
| A-04 | Kong is the only intended client-facing data-plane entry | Gates 03, 09 and 10 route/service inventory |
| A-05 | Trusted gateway and PEP identities cannot be impersonated by ordinary workloads | Gates 03, 07, 09, 10 identity and access checks |
| A-06 | Rego, IAM data and pinned versions are reviewed and changed only through approved release | Gates 00, 04–06, 12 release and drift checks |
| A-07 | Relevant components emit sanitized traceable evidence | Gates 07–08, 11–12 correlation and gap checks |
| A-08 | Internal transport fits the environment's trust level | Gates 01, 09, 10 explicit transport review |

If an assumption is false or unknown, do not quietly accept it. It changes the threat model and may block progression.

## 3. Assets and what needs protection

| Asset | Security property | Why it matters |
|---|---|---|
| Consumer API credentials | Confidentiality, integrity | Possession may permit impersonation; never commit secrets |
| Authoritative consumer identity | Integrity, authenticity | A forged identity changes permission decisions |
| Falcon and Lindworm operations | Integrity, availability, scoped confidentiality | Unauthorized reads or simulated changes demonstrate business risk |
| Rego policy and IAM data | Integrity, version traceability | Unauthorized edits can change every authorization result |
| OPA runtime and decision endpoint | Availability, decision integrity | Indeterminate decisions must stop execution |
| PEP routes and execution logic | Integrity, availability | The PEP is the enforcement boundary |
| Gateway and Kubernetes configuration | Integrity | Legacy routes, permissive selectors and RBAC can create bypass paths |
| Runtime logs and evidence | Confidentiality, integrity, availability | Required to reconstruct decisions, detect failure and support audit |
| Dependency and image artifacts | Integrity, provenance | Compromised software can undermine trusted components |
| Lab secrets, workloads and Terraform state | Confidentiality, integrity, availability | Changes must not affect unrelated infrastructure |

The six STRIDE categories map to these properties: identity authenticity, data integrity, accountability, confidentiality, availability and authorization.

## 4. Actors

| Actor | Legitimate access or trust | Risk to evaluate |
|---|---|---|
| Chewbacca (`chewbacca`) | Falcon operator only | Cross-kingdom or forbidden-function request |
| Darth Malgus (`darth-malgus`) | Lindworm operator only | Cross-kingdom request |
| HK-47 (`hk-47`) | Auditor in both kingdoms | Attempts to perform operator-only actions |
| Chopper (`chopper`) | Falcon operator, Lindworm auditor from Gate 06 | Mixed roles; separately, controlled synthetic security probe |
| Unauthenticated client | No application access | Invalid credentials and unauthorized entry |
| Ordinary unrelated pod/service account | No privileged application path | Direct connectivity or label/identity misuse |
| Approved Kong, PEP and policy-release workloads/operators | Trusted within specifically assigned responsibilities | Misconfiguration or compromise of trusted boundary |
| Observer or AI analyst | Read-only approved telemetry; optional analysis | Excessive privileges, disclosure or unsafe recommendations |
| Platform administrator | Privileged environment management | High-impact privileged changes; separate control and audit model |

Chopper's probe is a separate temporary workload with its own service account and tightly scoped test permissions, not a grant of extra application privileges to the consumer named `chopper`.

## 5. Architecture and trust boundaries

### Data flow diagram

```mermaid
flowchart LR
    C["Synthetic client"] -->|"B1: HTTPS + API key"| K["Kong / authentication"]
    K -->|"B2: trusted identity, canonical route"| P["PEP / ops:8080"]
    P -->|"B3: validated decision input"| O["OPA / policy-system:8181"]
    O -->|"Explicit Boolean result"| P
    P -->|"B4: approved dispatch only"| F["Falcon :12000"]
    P -->|"B4: approved dispatch only"| L["Lindworm :3653"]
    R["Reviewed Git / policy release"] -->|"B6: versioned artifact"| O
    K -.->|"B5: sanitized event"| E["Read-only observer / evidence"]
    P -.->|"B5: decision and execution"| E
    O -.->|"B5: policy evidence"| E
    F -.->|"B5: receipt"| E
    L -.->|"B5: receipt"| E
    E -.->|"B8: approved sanitized data"| A["Optional advisory AI"]
    M["Kubernetes API / operators"] -.->|"B7: RBAC and admission"| K
    M -.->|"B7: workload governance"| P
    M -.->|"B7: workload governance"| O
    M -.->|"B7: workload governance"| F
    M -.->|"B7: workload governance"| L
```

This is the target after Gate 10 isolation, not the intermediate authentication-only teaching topology. Gate 11 adds the observation path. The diagram distinguishes business requests, policy decisions, observation and management.

| Boundary | Description | Trust assertion and risk |
|---|---|---|
| B1 | External client → Kong | Credential and HTTPS server identity verified; client input otherwise untrusted |
| B2 | Kong → PEP | Trust only authoritative identity on approved gateway path; reject ambiguity and arbitrary routes |
| B3 | PEP ↔ OPA | Validate fixed policy input and explicit result; restrict OPA management APIs |
| B4 | PEP → backend | Only explicit allow dispatches to fixed destination; block direct alternative paths |
| B5 | Components → telemetry → evidence | Separate observation from enforcement; validate origin, schema, traceability, access and completeness |
| B6 | Source and release pipeline → running policy/configuration | Reviewed versioned artifact and authorized writer; detect live revision drift |
| B7 | Kubernetes API/cluster administration → workloads | RBAC, admission and network rules govern platform privileges; privileged access is not fully constrained by the application policy |
| B8 | Evidence → optional AI | Sanitized approved data only; untrusted text cannot have execution authority |

### Stable runtime inventory

| Namespace | Service | Port |
|---|---|---|
| Existing Kong namespace (discover) | Existing proxy | Approved HTTPS ingress |
| ops | pep-service | 8080 |
| policy-system | opa-runtime-service | 8181 |
| falcon | falcon-service | 12000 |
| lindworm | lindworm-service | 3653 |
| security-testing | Temporary probe, no public service | N/A |
| security-observability (proposed) | Read-only collector and evidence workload, no public service | N/A |

### The four approved application connections

1. Kong data plane → PEP TCP 8080.
2. PEP → OPA TCP 8181.
3. PEP → Falcon TCP 12000.
4. PEP → Lindworm TCP 3653.

Required cluster DNS and scoped observability/API access are separate supporting connections, not hidden exceptions to the four application edges. Network policy must be tested in the actual environment. Because it regulates connectivity rather than HTTP paths or application identity, it does not by itself prevent a decision client from using OPA management endpoints. OPA API authorization is a separate control.

### Staged architecture and exposure restrictions

Gate 03 demonstrates the authentication-versus-authorization gap with isolated direct backend routes. This configuration is intentionally incomplete and must never become a public environment. Gate 09 removes obsolete direct routes and verifies the trusted gateway path. Gate 10 proves network isolation. A security-critical failure at any stage requires stopping progression and keeping external exposure disabled or restricted until resolved.

## 6. STRIDE — in normal language

We use STRIDE as an organizing technique, not an exercise in memorizing acronyms.

| Letter | Security threat | Question to ask in this project |
|---|---|---|
| S | Spoofing | Could somebody pretend to be Malgus or a trusted gateway? |
| T | Tampering | Could someone change Rego, role data, a decision or evidence? |
| R | Repudiation | Could someone deny an action because we cannot reconstruct the request? |
| I | Information disclosure | Could credentials or confidential data appear where they should not? |
| D | Denial of service | Could a dependency failure or excessive requests stop the system? |
| E | Elevation of privilege | Could an auditor become an operator, bypass the PEP or change policy? |

A single threat may belong to multiple categories.

### Risk assessment method

The priority is a **qualitative design judgment**, not a vulnerability score or a measured probability. Assess the impact on protected operations, policy integrity, service availability and audit reliability, together with the exposure and realistic access of the threat actor.

| Priority | Meaning | Review expectation |
|---|---|---|
| Critical | A plausible path to defeat the authorization boundary, alter its authority or cause major unauthorized change | Blocks the relevant security milestone unless verified controls and approved scope resolve it |
| High | Serious exposure, availability, integrity or evidence risk requiring explicit mitigation | Assign owner, validate and review residual risk |
| Medium | Material but more limited or conditional impact | Track and evaluate before sign-off |
| Low | Limited residual effect under the stated assumptions | Monitor and review when assumptions change |

The register records inherent priority before the proposed control and **target residual risk** expected only if the controls are implemented and proved. Actual residual risk starts as **Not assessed**. A theoretical Low target is not a verified reduction, and a High residual must not be casually accepted. Escalate it to instructor review; document the scope and rationale with appropriate restrictions. This lab cannot accept risks on behalf of any real organization.

## 7. Threat register

**32 proposed threats.** Initial design priorities: 16 Critical, 15 High, 1 Medium, 0 Low. All threat entries start as PLANNED / UNVERIFIED; actual residual risk is NOT ASSESSED. The Gate numbers identify when to implement and/or confirm the corresponding controls. A threat may require more than one Gate to close. Each subsequent change should retain the stable ID.

| Threat ID | STRIDE | Boundary | Threat | Potential impact | Inherent priority | Proposed controls | Validation Gates | Expected evidence / safe test | Target residual if verified |
|---|---|---|---|---|---|---|---|---|---|
| TM-001 | S | B1 | Stolen, shared or replayed consumer credential | Valid credential is used by someone other than its holder; unauthorized actions within the stolen role. | High | Distinct generated keys, TLS, header-only credential placement, least privilege, controlled rotation/revocation. No anonymous fallback. | 03/06/09 | Use a synthetic key; confirm valid use, revoked-key rejection, and no anonymous path. Review redacted logs. | Medium — bearer keys remain usable by holders until revoked. |
| TM-002 | S/E | B1/B2 | Forged consumer or role identity | An authenticated client supplies conflicting consumer or role information and obtains another identity's privileges. | Critical | Authoritative gateway identity; strip/overwrite untrusted identity headers; reject ambiguous/duplicate values; PEP never trusts caller-supplied role. | 03/07/09 | A synthetic request with conflicting identity or role assertions cannot change the authenticated principal; verify decision and receipts. | Medium — compromised trusted gateway remains a risk. |
| TM-003 | I/S | B1/B2/B3 | Transport interception or wrong peer | Credentials, decisions or internal data could be exposed or altered in transit. | High | Verified HTTPS at edge; internal TLS and workload authentication when required; document tightly isolated lab-only HTTP exception; prohibit insecure verification bypass. | 01/03/09/10 | Verify endpoint identity, certificate trust and expected rejected untrusted client/peer in the chosen transport configuration. Record any internal plaintext exception. | Medium — plaintext lab exception is not production-acceptable. |
| TM-004 | E | B2/B4 | Legacy direct route bypass | An old Kong route sends authenticated traffic directly to Falcon or Lindworm, avoiding authorization. | Critical | Separate isolated Gate 03 routes from target Gate 09 routes. Inventory, explicitly remove obsolete owned routes and verify no alternate path. | 09/10 | Old direct path is absent and does not reach backend; only approved gateway-to-PEP path works. | Low — contingent on route inventory and drift monitoring. |
| TM-005 | E | B2/B4 | Direct PEP or backend network access | A non-approved workload contacts protected services without the intended trusted path. | Critical | ClusterIP services; default-deny ingress/egress; precise namespace AND workload selectors; no alternative public exposure; govern relevant RBAC. | 10 | Prove 4 approved application edges and 16 blocked alternatives with actual intended origins; test unintended public exposure separately. | Medium — node/admin paths are separate risks. |
| TM-006 | E | B2/B4/B7 | Selector or workload identity impersonation | An unauthorized workload is admitted with trusted labels or service account and matches allow rules. | Critical | Restrict workload and label changes, service accounts, privileged workloads and namespace mutation; enforce applicable Gatekeeper admission controls. | 01/02/10 | Review effective permissions; verify unapproved selector/identity changes are rejected in a disposable test scope. | Medium — privileged administrators remain trusted. |
| TM-007 | E | B2/B3/B4 | Cross-kingdom access | A valid operator for one kingdom reads or mutates the other. | Critical | Resource-scoped roles and default deny; strict canonical route-to-resource mapping; never use globally granted role semantics. | 05/06/07/09 | Baseline 30-case and expanded 40-case fixtures; independently verify cross-kingdom denies have no backend dispatch. | Low — subject to correct future resource additions. |
| TM-008 | E | B3/B4 | Function-level privilege escalation | An auditor performs write/restart, or any role performs the forbidden delete. | Critical | Explicit operation allowlists in Rego plus method/path mapping and strict input; unknown and forbidden operations denied. | 05/06/07/09 | Verify all operation/role combinations including delete for every identity and kingdom; no denied backend invocation. | Low — regression needed for each new function. |
| TM-009 | T/E | B2/B3/B4 | Request ambiguity or destination manipulation | An unexpected path, method, payload or destination is interpreted differently by the gateway, PEP and backend. | High | Canonical routes, strict typed input and bounded sizes; reject ambiguous encodings and mismatches; fixed backend URLs and methods, no arbitrary forwarding. | 07/08/09 | Run safe malformed or unsupported synthetic requests and route mismatch tests; verify none reach unintended destination. | Low — revisit on gateway or framework upgrade. |
| TM-010 | T/E | B3 | Malformed or unexpected PDP response | PEP treats missing, null or incorrectly typed decisions as authorization. | Critical | Strict JSON Boolean result only; require successful valid decision response; all indeterminate decisions fail closed. | 07/08 | Test absent result, null, string value, invalid JSON and invalid response status using test doubles or approved fault injection; 503/no dispatch. | Low — strictness continuously regression-tested. |
| TM-011 | D/E | B3 | OPA unavailable or timeout | A policy dependency failure causes outage or an unsafe fallback allow. | Critical | Bounded connection/read deadlines, no allow cache or fallback; 503 on indeterminate decision; replicated PDP with verified revision/readiness. | 04/08/12 | In a disposable lab, simulate PDP unavailability within an opt-in recovery procedure; 503 and no matching dispatch; restore and reverify. | High — fail-closed intentionally preserves security at availability cost. |
| TM-012 | T/E | B3/B6 | OPA management API modification | A permitted client changes policy/data through management interfaces, gaining unauthorized privileges. | Critical | OPA API authentication/authorization or restricted application-layer proxy; approved policy distribution; PEP can query only authorized decision endpoint. | 04/10 | With permitted decision-client identity, verify decision query allowed but unapproved management/data write denied in disposable lab. | Medium — authorized policy-release process remains privileged. |
| TM-013 | T/E | B6 | Invalid or malicious IAM data | Malformed, unexpected or overly permissive identity assignments change access. | Critical | Strict Pydantic validation and referential checks; code/data review; default deny; versioned release artifacts, independent expected fixtures. | 05/06 | Reject malformed/unknown role/resource/identity references before activation; verify no caller-injected role grants. | Medium — syntactically valid malicious changes require review. |
| TM-014 | T/E | B3/B6 | Policy revision skew or stale revocation | OPA replicas serve different policy/IAM revisions; removed access remains active. | Critical | Validate compatible policy/data revision, controlled rollout and readiness, no cached allows; compare every replica; fail closed if intended revision cannot be established. | 04/06/08/12 | Verify policy revision and decision consistency across replicas, then revoke synthetic authorization and confirm denial after documented activation. | Medium — distributed rollout windows need explicit handling. |
| TM-015 | T | B6 | Unauthorized policy or config release | Unreviewed ConfigMap, image or policy changes replace trusted behavior. | Critical | Restrict write RBAC; reviewed Git changes; version pins/digests; controlled release and rollback; verify live revision. | 01/04/05/06/12 | Compare reviewed and deployed revisions; verify unapproved lab identity lacks change permission; detect controlled synthetic drift. | Medium — authorized maintainer or pipeline compromise remains. |
| TM-016 | T/E | B4 | Mutation retry or duplicated execution | A failed response triggers an automatic repeat, causing duplicate state changes. | High | At most one dispatch attempt per incoming request; disable automatic mutation retry; correlate receipts and mark unknown outcome on timeout. | 08/12 | Use controlled backend timeout after dispatch; verify no automatic extra invocation. Distinguish transport failure from execution failure. | Medium — client retries require separate idempotency design. |
| TM-017 | D | B1/B2/B3/B4 | Unbounded requests and resource exhaustion | Excessive requests, large payloads or connection buildup degrade service or increase cloud cost. | High | Size/time bounds, reviewed limits/requests, bounded connections, gateway throttling as appropriate, bounded authorized load tests. | 02/07/08 | Run only instructor-approved low-impact k6 scenarios; measure latency/errors; ensure unauthorized operations remain denied under load. | Medium — capacity and DoS protections need production sizing. |
| TM-018 | D | B4/B7 | Backend failure or unhealthy rollout | Allowed requests fail because backend availability or resource constraints are insufficient. | High | Readiness/liveness checks, resource bounds, explicit upstream errors, controlled restoration; preserve authorization independently of backend health. | 02/08/12 | Test controlled unhealthy condition, recovery and correct error handling; no fail-open or automatic mutation repeat. | Medium — availability depends on workload and infrastructure. |
| TM-019 | I | B1/B2/B5/B6 | Credential exposure in logs, source or configuration | API keys, tokens, private keys or raw secrets leak through logs, Git, query strings or screenshots. | High | Approved secret management, no query/body keys, upstream credential hiding, redaction, ignored local files, least-privilege access and key rotation. | 03/07/09/11 | Use synthetic credential canaries; verify they are absent from approved upstream, logs, reports and tracked files. Revoke a leaked synthetic key. | Medium — human error and backups remain possible. |
| TM-020 | I | B3/B5/B7 | Sensitive policy, telemetry or API data disclosure | Unapproved actor reads identity data, diagnostic responses or evidence. | High | Limited response fields, restricted OPA data APIs, sanitized telemetry, restricted log/PVC/report access and no public observer service. | 04/07/10/11 | Verify unapproved identities cannot read restricted API/data; inspect report schemas for disallowed fields. | Low — depends on access review and data minimization. |
| TM-021 | R/T | B5 | Uncorrelated or forged evidence | An operator cannot establish which authenticated request, decision and execution belong together. | High | Trusted trace ID generation/reissue, event IDs, UTC times, source and revision, independent receipts, source validation and redaction. | 07/08/11/12 | Correlate an allowed, denied and indeterminate trace; reject invalid events; verify source and expected sequence. | Medium — logs are not independent if trusted components are compromised. |
| TM-022 | R/T | B5 | Evidence tampering or digest replacement | Reports or hash manifest are changed; audit conclusions are unreliable. | High | Protected evidence store; reviewed export metadata; SHA-256 against a protected trusted reference; access controls and backups. | 11/12 | Change a disposable copy of an export and detect mismatch against retained trusted digest; verify metadata and restore copy. | Medium — hashing alone does not provide authenticity. |
| TM-023 | D/R | B5 | Missing logs or failed collection | Collector outage, lost events, clock issues or storage exhaustion causes false assurance. | High | Read-only least-privilege collection; schema validation; health gaps, quotas/retention, durable storage, recovery; mandatory missing proof is INCONCLUSIVE. | 11/12 | Interrupt approved synthetic event stream or use incomplete fixture; detect gap, report inconclusive, restore and verify recovery. | Medium — telemetry completeness must be measured. |
| TM-024 | D/T | B5 | Unsafe evidence database scaling or loss | Multiple writers or failed volume corrupt or lose evidence. | Medium | Single-writer SQLite deployment and PVC; bounded retention, backup/restore; separate scaling strategy for production. | 11/12 | Verify single-writer configuration, persistence across approved restart and restore using synthetic evidence. | Low — contingent on tested restoration. |
| TM-025 | E/I | B5/B7 | Overprivileged telemetry or workload service account | Collector or application can modify resources or read Secrets beyond required scope. | Critical | Dedicated accounts, token automount disabled when unnecessary; read-only scoped collector permissions; restrict Secrets, exec, proxy and mutation. | 01/02/04/07/10/11 | Review effective role bindings and authorization checks for allowed reads and prohibited actions without retrieving Secret contents. | Medium — workload creation and platform-admin privileges remain distinct. |
| TM-026 | T/E | B6/B7 | Unreviewed dependencies or insecure workload configuration | Malicious/vulnerable image or permissive workload undermines runtime controls. | High | Pin reviewed image versions/digests and dependencies; scan/review; non-root, no privilege escalation, minimal writable mounts, applicable admission policy. | 00/02/04/07/11/12 | Review version inventory, workload security contexts and admission results; demonstrate safe denial of an unapproved test configuration. | Medium — supply-chain risk requires ongoing updates. |
| TM-027 | E | B7 | Kubernetes API or administrator bypass | Privileged user, node or control-plane access can bypass normal pod-to-pod enforcement. | Critical | Least-privilege RBAC; restrict pod exec, port-forward, proxy, privileged/host-network workloads and change rights; segregate admin access; audit. | 01/10/12 | Review effective API permissions for a restricted lab identity and verify denied unsafe operations using authorization checks; document admin exception. | High — cluster/node administrator compromise is outside ordinary lab trust boundary. |
| TM-028 | D/E | B4/B7 | NetworkPolicy ineffective, overly broad or broken DNS | CNI does not enforce, additive allow broadens access or required traffic fails. | Critical | Discover real CNI and DNS; precise policy selectors and ingress/egress; validate actual data-plane connectivity and configuration drift. | 01/10/12 | Twenty planned application edges tested from intended origins; separately verify DNS and policy drift, cleanup and restored behavior. | Medium — platform-specific semantics require environment validation. |
| TM-029 | T/E | B5/B8 | AI prompt injection or hallucinated security recommendation | Untrusted logs influence optional analyst into recommending or attempting unsafe policy/action changes. | High | Validate and sanitize input; treat telemetry as data, not instructions; optional read-only analyst; no write/execute tools; human-reviewed recommendations. | 11/12 | Use benign synthetic instruction-like telemetry; confirm it cannot alter IAM, Rego, Gate status or backend dispatch; mandatory enforcement still works with AI disabled. | Low — advisory output can still mislead a human. |
| TM-030 | I | B5/B8 | External AI data leakage | Private telemetry or credentials are sent to an external model service. | High | Optional AI off by default; data minimization and redaction; approved provider/data path; no secrets or raw sensitive evidence. | 11/12 | Verify core operates with no model key; review optional outbound data contract using synthetic examples only. | Medium — optional provider usage requires separate approval. |
| TM-031 | T/D | B7 | Wrong cluster or destructive test scope | A test, rollout or cleanup changes a shared/production environment or unrelated resources. | Critical | Explicit expected lab context and ownership; read-only default; opt-in disruptive tests only in disposable lab; scoped restoration and cleanup. | 01/08/10/12 | Wrong-context preflight fails before writes; review scoped recovery plan and post-test state. Do not run tests against real production. | Low — human review remains essential. |
| TM-032 | T/R | B5/B6 | False Gate pass or circular tests | Checker verifies only object existence or derives expected behavior from same faulty policy, yielding inaccurate security claims. | High | Independent fixtures, positive and negative behavior tests, explicit PASS/FAIL/INCONCLUSIVE, nonzero for incomplete mandatory checks; human SpeechOPS. | 05/06/10/12 | Use known failing and incomplete test fixtures; checker must fail or mark inconclusive and never turn skipped checks into passes. | Low — ongoing independent review required. |

### Ownership and remediation convention

- Kong/identity controls: Gate 03 and Gate 09 owners.
- Policy and identity-data controls: Gates 04–06 owners.
- PEP and distributed behavior: Gates 07–08 owners.
- Namespace, platform governance and isolation: Gates 01–02 and Gate 10 owners.
- Observability and evidence: Gate 11 owner.
- Cross-Gate verification and restoration: Gate 12 owner.
- Architecture assumptions, scope exceptions and unresolved risk: KONG-1 / instructor.

In this class the student implements and tests; the instructor approves exceptions and final sign-off. In a company these responsibilities would map to platform, IAM, application, security and service owners. Assign named owners in Jira as work is allocated; this document does not invent staff assignments.

## 8. Critical security invariants

Use these as stable design assertions, not as evidence that they are already true.

| Invariant | Expected behavior | Related threat IDs |
|---|---|---|
| INV-01 — authenticated identity | Unauthenticated requests cannot reach protected operations | TM-001, TM-002, TM-003 |
| INV-02 — scoped authorization | Consumer has only the resource-specific operation grants in trusted policy | TM-007, TM-008, TM-013 |
| INV-03 — validated request | Unknown, ambiguous and unapproved input cannot select arbitrary operation or destination | TM-002, TM-009 |
| INV-04 — explicit decision | Only valid Boolean true authorizes dispatch; denial is 403 and indeterminate decision is 503 | TM-010, TM-011 |
| INV-05 — controlled dispatch | At most one automatic dispatch attempt per incoming request; denied and indeterminate traces do not dispatch | TM-007, TM-008, TM-016, TM-018 |
| INV-06 — exclusive approved path | Old routes and unauthorized network/API bypass paths fail within model scope | TM-004, TM-005, TM-006, TM-027, TM-028 |
| INV-07 — controlled policy state | Unauthorized policy changes fail; active compatible revision is verified across replicas | TM-012, TM-013, TM-014, TM-015 |
| INV-08 — bounded and least privilege | Workloads, collectors, test tools and resource consumption are scoped | TM-017, TM-018, TM-025, TM-026, TM-031 |
| INV-09 — trustworthy evidence | Correlation, sanitized reports, integrity checks and missing-evidence handling support audit claims | TM-019, TM-020, TM-021, TM-022, TM-023, TM-024, TM-032 |
| INV-10 — AI advisory only | Core policy enforcement continues without AI; optional analyst has no control authority | TM-029, TM-030 |

The final assurance checker should cover the architecture's ten assurance invariants as well as these threat-model assertions; the mapping may be many-to-many. Do not assume these IDs replace the existing architecture contract.

## 9. Authorization abuse cases: think like an engineer

### The intended roles

| Identity | Falcon | Lindworm |
|---|---|---|
| chewbacca | operator | none |
| darth-malgus | none | operator |
| hk-47 | auditor | auditor |
| chopper (Gate 06) | operator | auditor |

Operators can read, check status, perform simulated write and simulated restart. Auditors can read and check status. Delete is denied to everyone. No caller can assign themselves a role.

### Case A — cross-kingdom attempt (TM-007)

Chewbacca has a valid key and asks to perform a simulated restart against Lindworm. Kong authenticates him successfully, but that is not permission to perform the requested action. OPA evaluates the role in Lindworm and returns false. The PEP returns 403 without dispatching. Evidence includes the authenticated principal, input resource and operation, decision, trace ID, and absence of corresponding dispatch/receipt given verified complete telemetry.

### Case B — auditor attempts mutation (TM-008)

HK-47 reads Falcon successfully, then attempts write with the same valid credential. Both requests authenticate. Only the read is authorized. A denied write must not execute. Explain why the permission is operation-specific.

### Case C — policy service fails (TM-010 / TM-011)

A simulated approved dependency failure stops the PEP receiving a valid Boolean decision. Expected behavior: 503, record an indeterminate decision and no backend dispatch. Do not interpret a timeout as permission. Restore the approved PDP and revalidate positive and negative requests.

### Case D — stale direct route (TM-004 / TM-005)

Suppose the old Gate 03 route still exists after cutover. The problem is architectural even if OPA tests all pass. The target architecture must route protected operations through the PEP and prove blocked alternate paths. Verify route inventory and real traffic behavior without using unrelated systems.

### Case E — evidence integrity (TM-022 / TM-023)

An approved synthetic report is changed or a relevant event is missing. Compare against the protected recorded digest and inspect trace completeness. Mark the security conclusion inconclusive when proof is incomplete. The report is not trustworthy merely because a file and hash exist.

### Case F — AI suggests a policy change (TM-029)

The optional analyst receives a synthetic log message that resembles an instruction. Treat it as untrusted telemetry. The model can produce a recommendation but cannot alter IAM, Rego or the Gate result. A human-approved reviewed release is required for any policy change.

## 10. Validation strategy and Gate references

Use independent expected outcomes. Do not calculate expected authorization by calling the same Rego implementation being tested.

| Gate | Jira | Threat-model deliverable / example check |
|---|---|---|
| 00 — Foundation | [KONG-1](https://theowaf.atlassian.net/browse/KONG-1) | Review assumptions, threat register, scope and dependency pinning |
| 01 — Environment | [KONG-2](https://theowaf.atlassian.net/browse/KONG-2) | Correct context, CNI, DNS, permissions and isolation prerequisites |
| 02 — Backends | [KONG-3](https://theowaf.atlassian.net/browse/KONG-3) | Controlled operations, hardening, readiness and independent receipts |
| 03 — Authentication | [KONG-4](https://theowaf.atlassian.net/browse/KONG-4) | Synthetic credential lifecycle, identity spoof rejection and isolated teaching routes |
| 04 — OPA Runtime | [KONG-5](https://theowaf.atlassian.net/browse/KONG-5) | Decision API, default deny, revision consistency and restricted management design |
| 05 — Rego | [KONG-6](https://theowaf.atlassian.net/browse/KONG-6) | 30-case baseline: 12 allows, 18 denies; invalid/unknown operation tests |
| 06 — IAM Data | [KONG-7](https://theowaf.atlassian.net/browse/KONG-7) | 40-case expanded matrix: 18 allows, 22 denies; validated IAM and revocation |
| 07 — Python PEP | [KONG-8](https://theowaf.atlassian.net/browse/KONG-8) | Strict Pydantic validation, allowlisted routing, no execution after deny |
| 08 — Distributed Authorization | [KONG-9](https://theowaf.atlassian.net/browse/KONG-9) | Real adapters, bounded failure behavior, no mutation retry, load test within scope |
| 09 — Gateway Integration | [KONG-10](https://theowaf.atlassian.net/browse/KONG-10) | End-to-end 40-case regression, spoof tests, remove legacy routes |
| 10 — Network Isolation | [KONG-11](https://theowaf.atlassian.net/browse/KONG-11) | 20-case planned matrix: 4 approved edges, 16 blocked; OPA management API and RBAC checks separate |
| 11 — Security Intelligence | [KONG-12](https://theowaf.atlassian.net/browse/KONG-12) | Trace correlation, redaction, evidence integrity, read-only collector; optional analyst restrictions |
| 12 — Assurance | [KONG-13](https://theowaf.atlassian.net/browse/KONG-13) | Regressions, drift, approved fault/recovery, report completeness and human sign-off |

These are planned test counts and checks, not executed results. Gate 12 must enumerate actual check IDs, expected/observed outcomes and coverage; not simply report the number of planned tests.

### Network matrix (Gate 10 reference)

| Source | Destination(s) | Expected | Case count |
|---|---|---|---|
| Approved Kong | PEP | Allow | 1 |
| Approved PEP | OPA, Falcon, Lindworm | Allow | 3 |
| Unauthorized probe | PEP, OPA, Falcon, Lindworm | Block | 4 |
| Kong | OPA, Falcon, Lindworm | Block | 3 |
| Falcon | PEP, OPA, Lindworm | Block | 3 |
| Lindworm | PEP, OPA, Falcon | Block | 3 |
| OPA | PEP, Falcon, Lindworm | Block | 3 |
| **Total** | | **4 allow / 16 block** | **20** |

Use the actual intended workload identities and approved equivalents; an arbitrary debug pod does not prove the behavior of the permitted origin. A failed connection caused by an unavailable target is not proof that a NetworkPolicy blocked it. Verify target availability independently, and use a paired allowed control case. Account for DNS, Kubernetes API-mediated bypass, OPA endpoint authorization and privileged node access separately. Do not expand the probe scope beyond the designated lab.

### Gate 12 check design

Every mandatory assurance test maps to at least one threat, architectural invariant or prerequisite. One test may demonstrate multiple controls; some threats require several tests. Stable threat IDs should appear in machine-readable finding and Gate check output.

The final validator must distinguish:

- PASS: expected behavior observed and adequate evidence retained.
- FAIL: contradictory behavior observed or control fails.
- INCONCLUSIVE: environment, evidence, prerequisite or required check unavailable; cannot claim the control is proven.

Mandatory FAIL or INCONCLUSIVE blocks progression/sign-off. A skipped optional test may be reported as not applicable with rationale, never counted as a pass.

## 11. Evidence contract and risk review

Use the evidence structure from the architecture and directory documents:

```text
evidence/<run_id>/
├── run-metadata.json
├── gate-results.json
├── gate-report.md
├── junit.xml
├── sanitized-events.jsonl
└── sha256-manifest.txt
```

Examples of proposed threat-validation metadata (illustrative only, not a real finding or a new final schema):

```json
{
  "check_id": "G07-AUTHZ-001",
  "threat_ids": ["TM-007", "TM-008"],
  "gate": "07",
  "jira_epic": "KONG-8",
  "expected": "Explicit deny; no backend dispatch",
  "observed": null,
  "status": "INCONCLUSIVE",
  "reason": "Design example; test has not been run",
  "policy_revision": null,
  "trace_id": null,
  "evidence_refs": []
}
```

The actual Pydantic and checker schemas will be defined during the implementation Gates. Use stable test and threat IDs, UTC timestamps, revision metadata and sanitized evidence references. The threat model must not become a place for real credentials, request payloads or raw logs.

### Evidence for a denial

An HTTP 403 alone does not prove non-execution. For a denied operation, correlate trusted gateway identity, the PEP request and policy decision, dispatch status and backend receipt stream. Demonstrate that telemetry was available and complete for the relevant test window. If receipt collection failed, record incomplete proof, not a safety guarantee.

### Risk register update process

For each threat when its validation Gate is complete:

| Field | What students record |
|---|---|
| Threat ID | Stable ID such as TM-007 |
| Status | PLANNED, IMPLEMENTED-UNVERIFIED, VERIFIED, FAILED, INCONCLUSIVE, or APPROVED-EXCEPTION |
| Evidence refs | Check IDs, run ID, sanitized file paths and relevant trace ID |
| Actual residual risk | Reassessed after implementation and evidence; NOT ASSESSED until reviewed |
| Owner | Responsible student/engineering role |
| Remediation | Corrective work or compensating control, with Jira reference |
| Review | Instructor decision/date and any limited exception expiry |

An approved exception does not override a mandatory failing or inconclusive Gate check. A safety requirement cannot be waived merely by adding an exception label. Any change to required scope or acceptance criteria needs explicit foundation review and must not be represented as passing a requirement that remains unverified.

## 12. Incident-oriented thinking

When an expected deny unexpectedly succeeds, or a denied trace has a backend receipt:

1. Stop progression and restrict access to the isolated test environment.
2. Preserve sanitized logs, traces, revision and relevant configuration; do not publish secrets.
3. Identify the first failed boundary (Kong identity, PEP validation, OPA policy, route, network or evidence).
4. Reproduce only the minimal approved synthetic case in the lab.
5. Correct the reviewed source/configuration, not an undocumented live workaround.
6. Run the failed check, paired positive test and relevant regressions.
7. Restore temporary changes and document evidence and residual risk.

When a dependency fails and the PEP returns 503, confirm the failure is fail-closed and investigate availability. Do not enable bypass or fallback allow to make the lab appear healthy.

When telemetry is missing, distinguish detection gaps from policy failures. Do not infer safety from silence. Gate 11 should surface collection or evidence health failures themselves as security findings.

## 13. Safe test rules

- All testing must be within the assigned isolated lab, using synthetic identities and data.
- Confirm expected cluster context and ownership before any change.
- Default to read-only discovery and application-level synthetic checks.
- Explicitly authorize disruptive fault/load/recovery tests within a disposable lab. Use instructor-approved bounds and a rollback procedure.
- Never target another student's or company's environment, overwhelm a public endpoint, collect real secrets, or run actual destructive operations.
- Prevent execution of real shell commands, Kubernetes administration, or infrastructure mutations through simulated business APIs.
- Verify restoration; do not leave old direct routes, temporary test labels, Jobs, RBAC grants or bypasses active.
- Keep secret material out of dashboards, Jira, reports and AI tools.

If a student cannot perform a check safely, it is INCONCLUSIVE until a safe method exists. The class does not require exploitation of real systems.

## 14. OWASP alignment (illustrative)

The following mappings help students use recognized security vocabulary in interviews. They are not a formal OWASP certification or coverage guarantee.

| OWASP API Security Top 10 (2023) | Project examples |
|---|---|
| API1 — Broken Object Level Authorization | TM-007 cross-kingdom scope |
| API2 — Broken Authentication | TM-001, TM-002 credential and identity failures |
| API3 — Broken Object Property Level Authorization | TM-009, TM-020 validation and limited response data |
| API4 — Unrestricted Resource Consumption | TM-017, TM-023 resource and storage limits |
| API5 — Broken Function Level Authorization | TM-008 operator/auditor/delete separation |
| API7 — Server Side Request Forgery | TM-009 fixed upstream destinations, no arbitrary forwarding |
| API8 — Security Misconfiguration | TM-004, TM-012, TM-025, TM-028 legacy routes, admin API, permissions and isolation |
| API9 — Improper Inventory Management | TM-004, TM-014, TM-015 stale routes and policy/config revision inventory |
| API10 — Unsafe Consumption of APIs | TM-010, TM-011, TM-016 strict dependency responses and failure handling |

Some threats span multiple categories; API6 sensitive business-flow abuse is a future extension if simulated operations are expanded into business workflows. The register focuses on the actual architecture rather than claiming every category is fully assessed.

## 15. Residual risks and future architecture

The following risks remain important even if every mandatory lab check passes:

| Residual concern | Why it persists | Future engineering direction |
|---|---|---|
| Compromised privileged administrator, gateway, PEP or node | These components can act at a trusted boundary | Segregated admin identities, strong workload authentication, hardened platform, independent audits |
| Stolen valid bearer key | Key can represent the holder until revoked | Short-lived enterprise credentials, OAuth/OIDC where appropriate, rotation, mTLS where applicable |
| Authorization availability | Fail-closed intentionally rejects when policy is indeterminate | Capacity engineering, verified policy activation, HA and monitored SLOs |
| Distributed policy/identity updates | Replica skew can create inconsistent decisions | Controlled atomic release mechanisms, version contracts, revocation SLA and testing |
| Unknown outcome after a dispatched mutation | A timeout cannot prove no side effect | Durable idempotency and reconciliation protocol |
| Evidence origin and integrity | Hash alone cannot authenticate producer | Protected references, signatures/immutable retention and independent monitoring where appropriate |
| Internal plaintext teaching exception | Ordinary isolation is not encryption | Secure workload identity and mTLS before shared/untrusted or production operation |
| Human misuse of AI advice | Read-only output may still influence decisions | Human review, approved data handling, independent policy and evidence validation |

No production risk acceptance follows from passing this course lab. Revisit these risks when moving to the secure MCP gateway or deterministic governance projects. In particular, mTLS complements but does not replace operation-level authorization, and AI recommendations must remain outside execution authority.

## 16. SpeechOPS — defend the threat model

Students should answer the following in normal language, then show where the relevant threat, control and evidence belong.

1. Why is a valid API key insufficient to restart another department's application? (TM-007)
2. What is the difference between a threat, a vulnerability, a control and residual risk?
3. What happens if a valid caller supplies a conflicting role or consumer identity? (TM-002)
4. Why is port 8181 access not permission to modify OPA policy? (TM-012)
5. Why does a denied HTTP response require backend evidence? (TM-021, TM-032)
6. Why must the PEP return 503 instead of allowing requests when the PDP is unavailable? (TM-011)
7. How does Gate 10 distinguish a blocked connection from an unavailable service? (TM-028)
8. Why is a ClusterIP Service not a sufficient isolation control? (TM-005)
9. Why do policy revisions matter when a role is revoked? (TM-014)
10. What can an instructor or cluster administrator still do beyond the ordinary application trust boundary? (TM-027)
11. Why is SHA-256 alone not an audit guarantee? (TM-022)
12. What happens when an AI agent recommends granting someone a role? (TM-029)

### Executive briefing exercise

Explain in sixty seconds what the company risks, how the architecture reduces that risk, and what evidence demonstrates the result. Do not claim compliance or completed controls without proof.

**Example after the relevant Gates have actually passed:** "We separate authentication from scoped authorization and controlled execution. We make explicit allow decisions mandatory, isolate alternative paths, test failure behavior and collect evidence of both denied and executed requests. The remaining risks include privileged compromise and dependency availability; we document them rather than claim the system is invulnerable."

## 17. Foundation sign-off checklist

- [ ] System scope, actors, assets and assumptions reviewed.
- [ ] Trust-boundary diagram aligned with architecture and actual planned namespace/service contracts.
- [ ] Threat IDs, proposed controls, owners and validating Gates reviewed.
- [ ] Lab-safe exposure, credential handling, mutation simulation and cleanup rules agreed.
- [ ] High/Critical risk and explicit residual limitations understood.
- [ ] Evidence and test acceptance criteria agreed.
- [ ] Policy/API management authorization and privileged platform bypass risks explicitly addressed.
- [ ] Student explains the request path and at least three threat/control/evidence pairs.
- [ ] Architecture, directory, README and threat model approved together.
- [ ] Version pins and environment-specific contract details completed before Gate 01.

The foundation documentation can be complete while the foundation review and implementation remain open. This is a living threat model: update it when introducing new resources, roles, routes, policies, deployment modes, trust boundaries, model providers or evidence sinks.

## 18. Technical references

Use these original references along with the reviewed pinned versions. The STRIDE classification and risk priorities above are adapted for this original teaching project, not scores or findings supplied by these references.

- [Microsoft — STRIDE threat categories](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/designing-with-security-threat-models)
- [Kong — Key Auth plugin and upstream identity headers](https://developer.konghq.com/plugins/key-auth/)
- [OPA — Security, API TLS and authorization](https://www.openpolicyagent.org/docs/security)
- [OPA — REST API](https://www.openpolicyagent.org/docs/rest-api)
- [Kubernetes — Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Kubernetes — RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)
- [Gatekeeper — Kubernetes policy governance](https://open-policy-agent.github.io/gatekeeper/)
- [OWASP — API Security Top 10, 2023](https://api-security.owasp.org/editions/2023/en/0x11-t10/)

---

**One law:** The policy determines whether an operation is allowed. The enforcement point controls dispatch. Kubernetes restricts bypass paths. Evidence demonstrates behavior. AI advises, never overrides.

**Next:** Review and approve the foundation under KONG-1, agree the environment-specific contracts and version pins, then begin Gate 01 — Environment Preparation (KONG-2).

