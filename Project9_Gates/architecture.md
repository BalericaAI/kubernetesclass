# Project 9 — OPA Runtime
## Two Kingdoms, One Law

**Daneel Center of Cloud, AI & DevOps — Kubernetes Security Engineering**

| Attribute | Value |
|---|---|
| Document | architecture.md |
| Project directory | `Project9_OPA_Runtime/` |
| Revision | 1.0 — proposed architecture baseline |
| Date | 18 December 2026 |
| Jira | [KONG — K8 Kong Project](https://theowaf.atlassian.net/issues?jql=project%20%3D%20KONG) |
| Foundation Epic | [KONG-1](https://theowaf.atlassian.net/browse/KONG-1) |
| Implementation status | Design only; Gates 01–12 not yet deployed or tested |
| Predecessor | Project 8 — OPA and Kong |
| Successor | Secure MCP gateway, Deterministic Governance Core (DGC), agentic security operations |

This is the proposed architectural contract for the class. Review it before freezing implementation. Concrete HTTP paths, event fields, component labels and operational bounds below are baseline design choices; adjust through the foundation Epic before generating manifests. No certification or production readiness is implied.

---

## 1. The business problem

Suppose a company has two internal applications. One team operates Falcon; another operates Lindworm. Both use the same API gateway. A legitimate employee has an API key, but that does not mean the employee can restart every application or modify every resource.

The company wants one predictable authorization system: one place for policy, one enforcement path, a record of every important decision, and evidence that unauthorized requests cannot bypass the system.

**Project 8 taught students how to protect the entrance. Project 9 teaches them how to make and enforce decisions about individual operations after authentication.**

The student should be able to say to a recruiter:

> I built a Kubernetes-based authorization architecture in which Kong authenticates the consumer, a Python policy enforcement point validates and normalizes each request, and OPA evaluates explicit Rego rules against versioned identity data. Network policies prevent alternative paths, and automated tests provide evidence that denied operations never reach the protected services.

### Business value

- Consistent enforcement across services without scattering role logic throughout every application.
- Smaller access scope and easier review or revocation of privileges.
- Predictable failure behavior: if the authorization service is unavailable, sensitive operations stop rather than silently bypassing policy.
- Evidence for audit, incident response, and security regression testing.
- An extensible pattern for future MCP tools, platform APIs, and agent actions.

### What this is not

This is not a production IAM provider, commercial SIEM, fully implemented SOAR system, or real destructive administration service. There is no required Vertex, Bedrock, Datadog or LangGraph dependency in the core. Kubernetes API RBAC, Gatekeeper admission control and runtime application authorization solve different problems. The lab uses simulated business operations on isolated workloads, never arbitrary shell execution, actual cloud mutations, or destructive Kubernetes API actions.

## 2. Entry conditions

Students should already have:

- Existing Terraform-managed GCP network and functioning GKE cluster, with access to the correct lab context.
- kubectl access, sufficient permissions for designated lab manifests, Git, a supported Python environment, container build capability, curl and a shell.
- Familiarity with Deployments, ClusterIP Services, DNS, Namespaces, ServiceAccounts, Secrets, RBAC and NetworkPolicy.
- Project 8 Kong Gateway and Gatekeeper installation or equivalent approved environment. Verify rather than reinstall blindly.
- A CNI that actually enforces NetworkPolicy; confirm in Gate 01 and prove with traffic in Gate 10.
- A private lab endpoint or tightly restricted access from approved clients. TLS at the external edge; do not expose an insecure intermediate configuration publicly.
- An isolated student cluster or instructor-approved isolated environment, with test scope and cleanup ownership identified.

No real employee credentials, customer data, shared production cluster, or production API key belongs in this exercise. Confirm context and namespace before writes. Verify compatible versions of Kubernetes, Kong/KIC (if used), Gatekeeper, OPA/Rego, Python, FastAPI, Pydantic v2, HTTPX, test tools and base images in Gate 00; pin reviewed versions or digests and retain a dependency manifest. Do not assume every installation uses identical Kong labels, DNS implementation, or deployment method.

## 3. Target architecture

```mermaid
flowchart LR
    C["Authorized lab client"] -->|"HTTPS + API key"| K["Kong Gateway / authentication"]
    subgraph OPS["Namespace: ops"]
        P["Python FastAPI PEP / Pydantic"]
    end
    subgraph POLICY["Namespace: policy-system"]
        O["OPA runtime / PDP"]
        D["Versioned Rego and scoped IAM data"]
        D --> O
    end
    subgraph FALCON["Namespace: falcon"]
        F["Falcon service :12000"]
    end
    subgraph LINDWORM["Namespace: lindworm"]
        L["Lindworm service :3653"]
    end
    K -->|"Trusted identity + fixed route"| P
    P -->|"POST /v1/data/kingdoms/authz/allow :8181"| O
    O -->|"Explicit true or false"| P
    P -->|"Only when allowed"| F
    P -->|"Only when allowed"| L
    K -. "sanitized events" .-> T["Security telemetry / read-only collector"]
    P -. "decision and execution events" .-> T
    O -. "policy revision and decision evidence" .-> T
    F -. "receipt" .-> T
    L -. "receipt" .-> T
    T --> E["Correlation + evidence store"]
    E -. "optional advisory analysis" .-> A["AI / LangGraph extension"]
    G["Gatekeeper + Kubernetes RBAC"] -. "admission / cluster governance" .-> OPS
    G -. "admission / cluster governance" .-> POLICY
```

The request path, policy decision path and observation path are distinct. The diagram represents the target after Gate 10, not the insecure intermediate demonstrations. The actual TLS termination and internal transport details depend on the student's approved configuration.

Plain-language flow:

```text
Client -> Kong -> Python PEP ----> OPA PDP
                    |  <---- allow / deny
                    |
                    +----> Falcon   (only on explicit allow)
                    +----> Lindworm (only on explicit allow)

All components -> sanitized telemetry -> evidence -> optional advisory analysis
```

A PEP is a **Policy Enforcement Point**. It controls whether a request is executed. A PDP is a **Policy Decision Point**. It decides whether policy permits the request. OPA does not execute business operations; Kong does not invent roles. A valid API key is evidence of possession of a credential, not a grant to perform any operation.

### Component inventory and canonical names

| Namespace | Component | Kubernetes object or interface | Port |
|---|---|---|---|
| Existing Kong namespace (discover) | Kong data plane | Existing gateway/proxy; sole approved client ingress | HTTPS configured in existing lab |
| `ops` | PEP | Deployment `policy-enforcement-point`, Service `pep-service` (ClusterIP) | 8080 |
| `policy-system` | OPA | Deployment `opa-runtime`, Service `opa-runtime-service` (ClusterIP) | 8181 |
| `falcon` | Falcon | Deployment `falcon`, Service `falcon-service` (ClusterIP) | 12000 |
| `lindworm` | Lindworm | Deployment `lindworm`, Service `lindworm-service` (ClusterIP) | 3653 |
| `security-testing` | Chopper probe | Temporary explicitly scoped test workload | N/A |
| `security-observability` (proposed) | Collector/correlation/evidence | Read-only collector; single-writer evidence workload and PVC | No public service |

Use the same canonical names throughout the lab; do not alternate between `opa-service` and `opa-runtime-service`. Configure explicit selectors and ports; check Service EndpointSlices when troubleshooting. Use namespace and pod labels with RBAC/Gatekeeper governance so ordinary workloads cannot impersonate the approved Kong or PEP selector identities. Harden workloads with non-root execution, minimal permissions, read-only root filesystem where supported, appropriate writable mounts, no privilege escalation, and CPU/memory requests and limits. Disable service account token mounts when the workload does not need the Kubernetes API.

### Proposed logical directory

```text
Project9_OPA_Runtime/
├── architecture.md
├── README.md
├── directory.md
├── threat-model.md
├── requirements/          # pinned versions, route and identity contracts
├── gates/
│   ├── gate01-environment/
│   ├── gate02-backends/
│   ├── gate03-kong-authentication/
│   ├── gate04-opa-runtime/
│   ├── gate05-rego/
│   ├── gate06-iam-data/
│   ├── gate07-pep/
│   ├── gate08-distributed-authz/
│   ├── gate09-gateway-integration/
│   ├── gate10-network-isolation/
│   ├── gate11-security-intelligence/
│   └── gate12-assurance/
├── apps/
│   ├── kingdoms/          # shared Falcon/Lindworm backend
│   └── pep/               # schemas, policy client, backend client
├── policies/              # Rego and versioned IAM/resource data
├── manifests/             # canonical shared deployable resources
├── tests/                 # unit, integration, network and assurance
├── evidence/              # sanitized, local generated outputs; not secrets
└── speechops/             # interview questions and instructor rubrics
```

Gate folders reference the canonical common resources; avoid inconsistent duplicate manifests. The detailed directory contract will be agreed in `directory.md`.

## 4. Authentication and authorization contracts

### Identity and scoped roles

| Consumer ID (canonical lab username) | Falcon | Lindworm | Introduced |
|---|---|---|---|
| `chewbacca` | operator | none | Gate 03 |
| `darth-malgus` | none | operator | Gate 03 |
| `hk-47` | auditor | auditor | Gate 03 |
| `chopper` | operator | auditor | Gate 06 |

| Operation | Operator | Auditor | No role |
|---|---|---|---|
| read | Allow | Allow | Deny |
| status | Allow | Allow | Deny |
| write (simulated) | Allow | Deny | Deny |
| restart (simulated) | Allow | Deny | Deny |
| delete (simulated) | Deny | Deny | Deny |

Delete remains denied even for operators. Every unknown identity, unknown resource, unknown operation, missing or revoked role, and unsupported policy input is denied or rejected before execution. Role membership comes from trusted, versioned IAM data, never from an HTTP role header or user-supplied JSON. Chopper is a deliberately interesting fourth identity: operator in one kingdom, auditor in the other.

Three consumers × two kingdoms × five operations = 30 baseline test cases (12 allow, 18 deny).

Four consumers × two kingdoms × five operations = 40 cases (18 allow, 22 deny). These are planned outcomes, not executed results. Unknown identity, invalid data, spoofing, and credential failures are additional tests outside the 40-case matrix.

### Edge authentication

Kong key-auth supplies authenticated consumer information to upstream services (including consumer ID and username when configured). The target PEP consumes a canonical authenticated identity only on the protected gateway path. Use distinct generated keys per consumer, header-only credentials, hide credentials from upstream when supported, and require HTTPS. Do not enable anonymous fallback. Demonstrate revocation with an actual old credential rejection. Configure and test a trusted identity propagation mechanism that removes or overwrites attacker-supplied identity headers (including duplicates, mixed casing, and conflicting values) before PEP execution. Verify plugin ordering and exact behavior in the pinned gateway version; never rely on the header name alone as proof of trust.

Gate 03 temporarily illustrates the authentication/authorization gap in the isolated lab; it is not an acceptable end state. Gate 09 removes direct legacy routes. Gate 10 proves network isolation, rather than trusting ClusterIP alone.

### Proposed route contract

Kong forwards the complete, canonical kingdom prefix to the PEP. The PEP maps allowlisted methods and paths to static destination and operation values; it does not accept user-controlled upstream URLs. The two backends share the same operation interface beneath their service address.

| Method | Edge path (Falcon example) | Resource | Action |
|---|---|---|---|
| GET | /falcon/read | falcon | read |
| GET | /falcon/status | falcon | status |
| POST | /falcon/write | falcon | write |
| POST | /falcon/restart | falcon | restart |
| DELETE | /falcon/delete | falcon | delete |

Lindworm uses the equivalent `/lindworm/...` paths. Backend paths may omit the kingdom prefix, but the PEP must perform the explicit mapping. Reject method/path mismatch, unknown paths, unexpected bodies, arbitrary forwarding destinations and ambiguous normalization (including encoded traversal). Health and readiness routes are internal and do not authorize application operations.

### PEP to OPA

Use a strict Pydantic v2 request boundary with forbidden unexpected fields, canonical enums for resource and operation, bounded sizes, and validation before network calls. Example proposed request body to `POST /v1/data/kingdoms/authz/allow`:

```json
{
  "input": {
    "schema_version": "1",
    "trace_id": "91c96007-aef6-4209-a0bc-0195112f2d34",
    "principal": "chewbacca",
    "resource": "falcon",
    "operation": "restart",
    "method": "POST"
  }
}
```

OPA evaluates Rego against trusted scoped role data and returns an explicit Boolean decision:

```json
{"result": true}
```

The PEP must require a successful response with a JSON Boolean `result`; never cast arbitrary values to truthy/falsey. Missing, null, string `"true"`, invalid JSON, unexpected response format, timeout, and an undefined decision are indeterminate; fail closed. Policy falls back to `default allow := false` for valid inputs with no grant.

The trace ID is generated or validated and reissued at the trusted boundary; it is not a role or secret. Policy version/decision evidence should be explicitly captured from the deployed policy revision and trusted decision log/provenance; do not infer it from the request or assume OPA's Boolean response contains revision metadata. Rollouts must prevent inconsistent active policy/data combinations: validate every replica, remove unready revision-skewed instances and fail closed if the intended contract cannot be established. Rego semantics and version are pinned and tested in Gate 05.

### Enforcement sequence and failure semantics

1. Kong authenticates the credential and produces authoritative identity.
2. PEP validates method, normalized route, request size, principal and schema.
3. PEP requests a decision for exactly this input using bounded timeout and connection pooling.
4. If explicit Boolean false, stop; return 403 and record denied.
5. If the decision is unavailable or indeterminate, stop; return 503 and record reason.
6. Only for explicit true, call one allowlisted backend operation. No speculative or parallel backend calls.
7. Record the backend response/receipt and outcome independently of the authorization decision.

| Condition | Expected behavior |
|---|---|
| Invalid or missing credential | 401 (authentication layer; verify gateway response) |
| Valid principal, valid request, explicit OPA deny | 403 |
| Invalid route/method/payload | 400/404/405/422 as defined by the interface; no backend dispatch |
| OPA unreachable, timeout or invalid output | 503; no dispatch |
| Explicit allow, successful simulated operation | Appropriate 2xx response and matching receipt |
| Backend fails or times out after allow | 502/504 or documented mapped failure; execution outcome may be unknown |

An allowed decision does not prove execution succeeded. A timeout after dispatch is not proof of non-execution. Disable automatic mutation retries and do not cache allow decisions in this lab. The design permits at most one dispatch attempt per incoming request; it does **not** guarantee globally exactly-once side effects when clients retry or the network fails. Production idempotency would require a separate idempotency contract and durable deduplication.

## 5. Trust boundaries and isolation

| From | To | Approved flow |
|---|---|---|
| Approved clients | Kong proxy | HTTPS, authenticated client request |
| Kong data-plane pods | PEP | TCP 8080 |
| PEP pods | OPA | TCP 8181, decision API only at application layer |
| PEP pods | Falcon | TCP 12000 |
| PEP pods | Lindworm | TCP 3653 |
| Workloads that require DNS | Actual cluster DNS endpoints | UDP/TCP DNS ports, as appropriate to cluster |
| Observability collector | Kubernetes API or approved telemetry source | Least-privilege read only, only if needed |

Default deny ingress and egress in `ops`, `policy-system`, `falcon` and `lindworm`; allow precise namespace AND pod selectors and required ports. Verify ingress and egress together, CNI enforcement, DNS behavior (including node-local DNS where used), exact target ports and policy additivity. No backend LoadBalancer, NodePort, direct public Ingress, or alternate Kong route. Keep configuration/admin APIs and test workloads restricted.

**NetworkPolicy is a layer 3/4 control, not a route, HTTP method, user identity, or authorization policy.** OPA's port 8181 includes more than the decision endpoint; the PEP must only call the fixed decision API, and OPA must enforce API access control or be behind a restricted application-layer proxy that excludes policy/data modification for the PEP. Implement OPA server authentication/authorization and controlled policy distribution; verify unapproved policy/data writes fail even from a permitted network path. Use internal TLS/workload authentication when operating in a shared or less trusted environment. Plain HTTP inside a tightly isolated lab is an explicitly documented teaching compromise, not equivalent to mTLS, not production-grade transport protection.

RBAC limits Kubernetes API users and service accounts, and Gatekeeper governs resource admission/audit. Neither replaces application authorization. Restrict workload creation, label modification, exec, port-forward, pod/service proxy and policy/config changes to approved staff. A cluster administrator, compromised node or privileged workload remains outside the ordinary namespace trust model.

### Gate 10 planned network evidence

Test the four allowed application edges (Kong→PEP, PEP→OPA, PEP→Falcon, PEP→Lindworm), plus sixteen denied alternatives split across the actual source workloads and namespaces: unauthorized probe→each of four protected services; Kong→OPA/Falcon/Lindworm; Falcon→PEP/OPA/Lindworm; Lindworm→PEP/OPA/Falcon; OPA→PEP/Falcon/Lindworm. This is 4 + 16 planned checks. Verify approved sources with the correct selectors and confirm blocked cases from the actual intended origin or an instructor-approved equivalent. A test from an unrelated debug pod is not evidence of a permitted production workload path. DNS, health checks, OPA API authorization, API-level bypass and administrator access are separate checks. Restore any temporary testing access on completion.

## 6. Threat model summary

| Threat / failure | Required control | Evidence |
|---|---|---|
| Stolen or leaked API key | TLS, no query/body keys, generated credentials, revocation, no secret logs | Revoked credential rejected; redacted logs |
| Consumer/role spoof | Authoritative gateway identity, strict schema, scoped policy data, protected network path | Spoof/duplicate header tests; matrix |
| Direct backend or PEP bypass | Remove legacy routes, ClusterIP + NetworkPolicy, RBAC and selector governance | Negative network/connectivity and route tests |
| Direct OPA admin manipulation | Restricted API authorization, approved policy/data distribution, version review | Unapproved policy/data mutation rejected |
| Authorization outage / malformed response | Bounded timeouts, strict Boolean, fail closed | 503 and no matching backend receipt |
| Policy drift / inconsistent replicas | Validated revision, rollout checks, policy tests and known-good rollback | Per-replica revision and decision checks |
| SSRF / route tampering | Static route-to-operation/destination mapping and input validation | Rejection of unexpected routes and URLs |
| Excessive privileges / resource pressure | Workload hardening, quotas/limits where applicable, read-only collector RBAC | Manifest checks, controlled recovery tests |
| Evidence loss or tampering | Trace-linked sanitized structured events, durable evidence, digest and protected retention | Correlation, evidence integrity and storage tests |
| AI manipulation / hallucination | AI excluded from allow/deny and execution authority; validated input; no write tools | Policy still works with advisory analysis disabled |

Residual risk: gateway or PEP compromise, stolen valid credentials, privileged cluster administrators, node compromise, misconfigured transport, inconsistent policy deployment and telemetry loss. Design review and deployment evidence must identify which risks remain. This document is not a full production threat model; Gate 00 produces `threat-model.md`.

## 7. Security intelligence: deterministic first, AI second

Gate 11 introduces observation, not a second authorization engine. Emit separate authentication, authorization, execution, policy revision, network test and system-health events. Keep decision outcomes and backend outcomes separate. Use a common Pydantic schema and JSON Lines output; correlate by trace ID, UTC timestamp, trusted source and policy revision.

Example normalized authorization event (illustrative):

```json
{
  "schema_version": "1",
  "trace_id": "91c96007-aef6-4209-a0bc-0195112f2d34",
  "event_id": "f21ca8af-3f53-49dc-af5f-39905506b40a",
  "timestamp": "2026-12-18T19:00:00Z",
  "source": "pep",
  "event_type": "authorization_decision",
  "principal": "chewbacca",
  "resource": "lindworm",
  "operation": "restart",
  "decision": "deny",
  "reason_code": "scope_denied",
  "policy_revision": "example-revision",
  "http_status": 403
}
```

No API keys, bearer tokens, Secret contents or arbitrary payload dumps. Restrict log access, bound retention and storage, log collection failures as findings, and treat missing telemetry as inconclusive rather than proof of safety. For the lab, a single-writer SQLite store with PVC, backed up and tested for recovery, avoids a distributed database exercise. Do not scale SQLite writers horizontally; a production adaptation needs a suitable shared store or durable queue.

Example deterministic correlation rules: repeated auth failures; authorization denials; cross-kingdom attempts; identity/header anomalies; direct-service probes; OPA timeout/unavailable events; invalid PDP outputs; policy-revision drift; backend invocation linked to denied trace; evidence/control-health gaps.

Chopper replays instructor-approved test cases with synthetic identities and data only. Correlate each test with actual receipts and component events. Hash evidence exports using SHA-256; a digest can reveal content changes against a trusted reference, but by itself does not authenticate the author or prevent an attacker replacing both document and digest. Protect the digest manifest, record run/revision metadata, and store instructor-approved evidence in a controlled location.

Optional LangGraph or an LLM may summarize incident patterns, explain findings or recommend investigation. It cannot grant access, execute operations, modify IAM or Rego, or decide Gate completion. The entire project remains functional without any AI API. This is the architectural bridge to a DGC and later agentic security; policy controls action, not the language model.

## 8. Jira roadmap and installation order

All 13 Epics were created in KONG and verified as Epic work items with status To Do on 18 December 2026. Each Gate depends on the preceding design/validation milestone. Dependencies are recorded in the Epic descriptions; Jira issue-link relationships are not yet configured. Implementation stories will be created as the class progresses, not assumed completed.

| Jira Epic | Milestone | Title | Prerequisite |
|---|---|---|---|
| [KONG-1](https://theowaf.atlassian.net/browse/KONG-1) | Foundation | Architecture Freeze and Project Foundation | Existing Project 8 |
| [KONG-2](https://theowaf.atlassian.net/browse/KONG-2) | Gate 01 | Environment Preparation | KONG-1 |
| [KONG-3](https://theowaf.atlassian.net/browse/KONG-3) | Gate 02 | Falcon and Lindworm | KONG-2 |
| [KONG-4](https://theowaf.atlassian.net/browse/KONG-4) | Gate 03 | Kong Authentication | KONG-3 |
| [KONG-5](https://theowaf.atlassian.net/browse/KONG-5) | Gate 04 | OPA Runtime | KONG-4 |
| [KONG-6](https://theowaf.atlassian.net/browse/KONG-6) | Gate 05 | Rego Policy Engineering | KONG-5 |
| [KONG-7](https://theowaf.atlassian.net/browse/KONG-7) | Gate 06 | Data-Driven IAM | KONG-6 |
| [KONG-8](https://theowaf.atlassian.net/browse/KONG-8) | Gate 07 | Python Policy Enforcement | KONG-7 |
| [KONG-9](https://theowaf.atlassian.net/browse/KONG-9) | Gate 08 | Distributed Authorization | KONG-8 |
| [KONG-10](https://theowaf.atlassian.net/browse/KONG-10) | Gate 09 | Trusted Gateway Integration | KONG-9 |
| [KONG-11](https://theowaf.atlassian.net/browse/KONG-11) | Gate 10 | Network Isolation | KONG-10 |
| [KONG-12](https://theowaf.atlassian.net/browse/KONG-12) | Gate 11 | Security Intelligence and Resilience | KONG-11 |
| [KONG-13](https://theowaf.atlassian.net/browse/KONG-13) | Gate 12 | Automated Security Assurance | KONG-12 |

### Foundation — Architecture Freeze and Project Foundation (KONG-1)

**Objective:** Freeze the Project 9 architecture and engineering contracts before implementing the Gates.

**Scope:** Architecture, directory structure, README, trust boundaries, threat model, route and identity contracts, version pinning, safe lab scope.

**Exit criteria:** Review architecture.md against all 12 Gates; reconcile canonical names and contracts; document prerequisites, rollback, and explicit non-goals; student can explain authentication vs authorization and the trust model.

### Gate 01 — Environment Preparation (KONG-2)

**Objective:** Prove the existing Kubernetes environment is ready for Project 9.

**Scope:** Confirm active context, nodes, namespaces, DNS, RBAC, Kong, Gatekeeper, and network-policy-capable CNI.

**Exit criteria:** Preflight produces evidence for healthy nodes, correct context, access and service discovery; verify lab isolation and CNI capability; SpeechOPS: explain dependency order and troubleshoot a failed preflight.

### Gate 02 — Falcon and Lindworm (KONG-3)

**Objective:** Deploy the two controlled backend kingdoms using a common FastAPI application.

**Scope:** Hardened workloads, ClusterIP services, Falcon port 12000 and Lindworm port 3653, read/status and simulated mutation operations, health and recovery.

**Exit criteria:** Both services ready and independently tested; mutations are simulated and observable; unhealthy pod recovers; SpeechOPS: describe service/targetPort and workload hardening.

### Gate 03 — Kong Authentication (KONG-4)

**Objective:** Require authenticated consumer identity at the edge before downstream authorization.

**Scope:** Three initial consumers (Chewbacca, Darth Malgus, HK-47), unique generated credentials, Kong routes and trusted identity propagation; isolated illustration of authN without authZ.

**Exit criteria:** Valid credentials accepted and missing/invalid rejected; spoofed client identity cannot override Kong identity; exposure gap demonstrated only in isolated lab; SpeechOPS: explain authentication vs authorization.

### Gate 04 — OPA Runtime (KONG-5)

**Objective:** Deploy replicated standalone OPA as the runtime policy decision point.

**Scope:** policy-system namespace, opa-runtime Deployment, opa-runtime-service:8181, versioned policies/data, health and fail-closed integration contract.

**Exit criteria:** Health and decision API work; default deny; replicas agree on active policy revision; admin endpoints not exposed externally; SpeechOPS: explain PDP vs Gatekeeper admission.

### Gate 05 — Rego Policy Engineering (KONG-6)

**Objective:** Implement explicit operation-level authorization rules and default deny.

**Scope:** Rego rules for identities, kingdom and operation; 30 planned baseline cases (12 allow, 18 deny); unit and mutation tests.

**Exit criteria:** Baseline test matrix and negative/mutation checks pass; unknown operations and identities denied; no permissive fallback; SpeechOPS: defend default deny and a sample decision.

### Gate 06 — Data-Driven IAM (KONG-7)

**Objective:** Separate scoped identity and role data from policy logic and introduce Chopper.

**Scope:** Versioned scoped role/identity JSON, strict Pydantic validation at Python boundary, role revocation; expanded 40 cases (18 allow, 22 deny).

**Exit criteria:** Full 40-case matrix passes; revocation verified; policy ignores user-supplied role assertions; invalid data rejected before activation; SpeechOPS: explain data-driven IAM and least privilege.

### Gate 07 — Python Policy Enforcement (KONG-8)

**Objective:** Implement the FastAPI PEP which converts trusted requests into deterministic authorization input.

**Scope:** ops namespace; policy-enforcement-point Deployment, pep-service:8080; Pydantic contracts, fixed route-to-resource and operation mapping, strict decision Boolean, isolated test doubles.

**Exit criteria:** Unit tests prove deny never invokes backend; malformed/unknown inputs rejected; mock policy/backend adapters only in tests; SpeechOPS: describe PEP vs PDP.

### Gate 08 — Distributed Authorization (KONG-9)

**Objective:** Connect PEP to real OPA and backend services with bounded failure behavior.

**Scope:** HTTPX adapters, connection reuse, timeouts, no mutation retries or decision caching, 403 deny and 503 decision-unavailable, backend receipts, controlled k6 tests.

**Exit criteria:** Allowed calls execute once per request; denied and indeterminate requests generate no backend invocation; OPA outage/invalid result fail closed; SpeechOPS: explain availability vs security.

### Gate 09 — Trusted Gateway Integration (KONG-10)

**Objective:** Route authenticated external traffic exclusively through Kong to PEP.

**Scope:** Replace legacy direct backend routes; preserve kingdom route prefixes, enforce authoritative consumer identity, run spoof and credential-lifecycle tests.

**Exit criteria:** Kong routes only to PEP; 40-case authorization regression via edge passes; spoof tests and old-route rejection pass; keep isolated until Gate 10; SpeechOPS: trace request end to end.

### Gate 10 — Network Isolation (KONG-11)

**Objective:** Enforce approved traffic edges and disallow direct access to protected services.

**Scope:** Default deny in ops, policy-system, falcon and lindworm; Kong→PEP:8080, PEP→OPA:8181, PEP→Falcon:12000/Lindworm:3653, DNS as needed; security-testing Chopper probes.

**Exit criteria:** CNI-enforced 20-case planned matrix (4 allow, 16 block); bypass paths fail; OPA admin APIs protected; SpeechOPS: distinguish NetworkPolicy, RBAC and application authorization.

### Gate 11 — Security Intelligence and Resilience (KONG-12)

**Objective:** Turn security telemetry into actionable, verifiable findings without inserting AI into decisions.

**Scope:** Normalized Pydantic events, read-only collector RBAC, deterministic correlation, bounded single-replica SQLite evidence store, SHA-256, controlled Chopper replay; optional LangGraph.

**Exit criteria:** Correlate deny, spoof, outage, policy drift and bypass signals; reconstruct trace with sanitized evidence; optional AI advisory only; SpeechOPS: incident briefing and evidence limits.

### Gate 12 — Automated Security Assurance (KONG-13)

**Objective:** Build a reproducible final checker and prove system behavior, recovery and operational readiness.

**Scope:** Modular gates, 10 assurance invariants, regression/resilience/drift/restoration, JSON/Markdown/JUnit outputs, CI, explicit opt-in for disruptive tests in safe lab, final SpeechOPS.

**Exit criteria:** All mandatory checks pass; fail/inconclusive blocks sign-off; verify recovery and report hashes; planned test counts reconciled with actual results; SpeechOPS reviewed by human, target 80/100 with no critical misconceptions.

## 9. Definition of Done and assurance

A Gate is complete only when its manifests/code are reviewed, documented steps are reproducible, expected successful and unsuccessful tests pass, sanitized evidence is retained, and the student can explain the architecture and business value.

The final checker should validate ten invariants:

1. Correct lab context, dependencies and deployment integrity.
2. Known authenticated consumer identity at the edge.
3. Trusted identity propagation; spoof attempts fail.
4. Default-deny, scoped data-driven policy; expected matrix results.
5. Strict PEP schema and allowlisted routing, no dispatch after deny.
6. PDP outage/malformed response fails closed, with no mutation retry.
7. Backend receipt and trace match for allowed operations.
8. Network and API bypass attempts fail, including unauthorized OPA management.
9. Sanitized correlation, versioned policy and verifiable evidence.
10. Controlled recovery/restoration and final reproducible report.

Mandatory checks report PASS, FAIL or INCONCLUSIVE (and explain why). FAIL or INCONCLUSIVE on mandatory security checks blocks completion. Never report a skipped check as passed. The earlier matrix sizes and approximately 240 candidate final checks are planning targets only, not proof that tests exist or have run. Gate 12 will enumerate actual check IDs and sample counts, produce JSON, Markdown and JUnit results, and return nonzero for unsafe or incomplete results. Use explicit opt-in and a verified disposable lab context for disruptive tests, with bounded duration, recovery procedure, and post-test restoration; no destructive tests against shared systems.

### Evidence convention (proposed)

```text
evidence/<run_id>/
  run-metadata.json
  gate-results.json
  gate-report.md
  junit.xml
  sanitized-events.jsonl
  sha256-manifest.txt
```

Record timestamps, student/lab identifier, Git revision, tool versions, contract/policy version, test ID, expected/observed outcome and sanitized supporting evidence. Do not store secrets or unredacted request payloads in Git. Retention is a configurable course policy, not a FedRAMP claim.

### SpeechOPS

Each Gate includes a spoken explanation, a whiteboard request flow, at least one troubleshooting question, and a company-value statement. The final human-reviewed defense uses a proposed 100-point rubric: architecture and boundary accuracy (30), implementation and evidence (25), troubleshooting and failure modes (20), security/operational tradeoffs (15), business communication (10). Target 80/100 and no critical misconceptions (e.g. “valid key means authorized,” “a missing decision is allowed,” or “the LLM can override OPA”). Students should explain their own work without relying on AI to supply their answers.

## 10. Operations and rollback

Install forward by Gate order; never treat an intermediate teaching configuration as internet-ready. Before each Gate record previous known-good revisions and object inventory. If a check fails, stop progressing, preserve sanitized evidence and troubleshoot the smallest failing boundary. For security-critical failure, keep external access disabled until verified safe. Roll back approved policy/data and workloads as a compatible unit; remove stale bypass routes; rerun the applicable negative tests. For cleanup delete only owned lab resources after scope verification, preserve evidence as required, and do not destroy the shared Terraform state or unrelated Project 8 services.

**Future progression:** Project 10 introduces secure MCP ingress with authenticated transport (mTLS and, as appropriate, OAuth). Project 11 generalizes the PEP/PDP pattern into a deterministic governance pipeline (event validation, policy evaluation, decision, planner, execution and evidence). Project 12 adds advisory security agents behind that governance boundary. These are design directions, not deliverables of Project 9.

## 11. Primary technical references

The lab design is original; confirm actual behavior against pinned component versions.

- [Kong key-auth plugin](https://developer.konghq.com/plugins/key-auth/) — credential locations and upstream consumer headers.
- [OPA REST API](https://www.openpolicyagent.org/docs/rest-api) — policy decision and management APIs.
- [OPA security guidance](https://www.openpolicyagent.org/docs/security) — secure API transport and endpoint authorization.
- [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/) — network-plugin requirements, selectors and limits.
- [Gatekeeper](https://open-policy-agent.github.io/gatekeeper/) — admission and audit policy.

---

**Foundation sign-off:** review this document, freeze the route/schema/identity contracts and version choices, prepare directory.md, README.md and threat-model.md, and establish the safe test environment before beginning Gate 01.

