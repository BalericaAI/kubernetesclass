# Project 10 — Secure Agentic AI and MCP Gateway: Architecture

**Daneel Center of Cloud, AI & DevOps — Kubernetes / AI Platform Security Engineering**

**Primary platform:** Google Kubernetes Engine (GKE), Vertex AI / Gemini  
**Optional future parity:** Amazon EKS, Amazon Bedrock / Claude (not live tested)  
**Project:** [KONG-55](https://theowaf.atlassian.net/browse/KONG-55) | [Deployment README](README.md)

## 1. Start here: what we built and why

A company wants AI-assisted access to internal applications. It does not want an AI system to receive unrestricted network access, credentials, or administrative powers. Project 10 establishes a private MCP gateway, authenticates workloads, evaluates their requested operations against deterministic rules, and then uses AI to analyze security evidence.

Think of a secure office building:

- **NetworkPolicy** determines which doors a workload can reach.
- **mTLS** checks the machine's certificate at the door and encrypts its connection.
- **OAuth** identifies the logical client and validates its credential.
- **MCP** exposes a defined business interface, not an unrestricted tunnel to a network.
- **OPA and the MCP enforcement layer** decide which specific action is permitted.
- **Security intelligence agents** review evidence and recommend next steps; they do not hold the keys to the building.
- **Independent assurance** proves that the rules were exercised as intended.

> **AI analyzes and recommends. Deterministic controls authorize and enforce. Humans retain change authority.**

The Falcon and Lindworm applications are fictional simulations. Their tool operations use synthetic data and counters. This document describes the intended configuration after Gate09 promotion and the Gate11 analysis exercise, not evidence of a live deployment.

### Visual references

- [Three-page architecture visual (PDF)](project10_architecture_visuals.pdf): runtime topology, network policy matrix, evidence/AI/assurance flow.
- [Open the companion Canva architecture design](https://www.canva.com/d/UW2vmEly89aW7ev) — three landscape pages for instructor walkthrough and class revision.
- The Mermaid diagrams below render on GitHub. Solid arrows in the network diagram represent permitted initiation; arrows in sequence and evidence diagrams describe logical processing, not additional NetworkPolicy permissions.

## 2. Architecture at a glance

There are three planes. Do not combine their permissions when adding functionality.

| Plane | Responsibilities | What must never happen |
|---|---|---|
| Runtime request / enforcement | NGINX gateway, MCP, identity, PKI, OPA, fixed backend dispatch | A client bypasses the gateway or PDP; an LLM grants tool access |
| Intelligence / evidence | Typed sanitized evidence, bounded specialist analysis, durable state, Gemini, human review | The inference worker inherits MCP routes, signing privileges or backend credentials |
| Independent assurance | Reviewer workstation, independent validators, controlled regression and evidence reconciliation | The validator deploys resources, changes policy, invokes tools or calls the model |

## 3. Namespace architecture and permitted connections

The following diagram shows all nine namespaces and both distinctly selected Pod roles within observability. Namespace boundaries are security administration boundaries; allowed Pod traffic is deliberately narrower.

```mermaid
flowchart LR
    subgraph GKE["Private GKE cluster — Project 10"]
        direction LR
        subgraph OBS["p10-observability"]
            A["MCP-facing agent<br/>role=agent"]
            V["Inference-only Job<br/>role=vertex"]
        end
        subgraph GW["p10-mcp-gateway"]
            G["NGINX<br/>443 → 8443"]
        end
        subgraph MCP["p10-mcp"]
            M["MCP server / PEP<br/>8443"]
        end
        subgraph PKI["p10-pki"]
            B["OpenBao<br/>8200"]
        end
        subgraph ID["p10-identity"]
            K["Keycloak<br/>8443"]
        end
        subgraph POLICY["p10-policy-system"]
            O["OPA / PDP<br/>8443"]
        end
        subgraph FAL["p10-falcon"]
            F["Falcon<br/>8080"]
        end
        subgraph LIN["p10-lindworm"]
            L["Lindworm<br/>8080"]
        end
        subgraph TEST["p10-security-testing"]
            U["Untrusted probe<br/>all listed destinations denied"]
        end
        A -->|"443 / 8443 · mTLS + bearer"| G
        A -->|"8200 · CSR enrollment"| B
        A -->|"8443 · OAuth"| K
        G -->|"8443 · separate mTLS"| M
        M -->|"8200 · signed CRL"| B
        M -->|"8443 · verified JWKS"| K
        M -->|"8443 · mTLS policy request"| O
        M -->|"8080 · allowed HTTP"| F
        M -->|"8080 · allowed HTTP"| L
    end
    V -->|"WIF metadata · canonical TCP 80"| W["GKE metadata server"]
    V -->|"443 · approved Google API VIP"| X["Vertex AI / Gemini"]
    classDef allow fill:#e3f5ed,stroke:#087d78,color:#133047
    classDef runtime fill:#e2effb,stroke:#527597,color:#133047
    classDef blocked fill:#fbeff0,stroke:#a63d43,color:#133047
    class A,V,W,X allow
    class G,M,B,K,O,F,L runtime
    class U blocked
```

**Reading the arrows:** an arrow is a permitted new TCP connection. Successful authentication, authorization, signing or inference is a separate matter. Reply traffic for an established permitted connection is stateful; it does not imply permission to initiate a reverse connection. DNS is a constrained exception described in Section 5. This is not an Internet-facing gateway.

### 3.1 Namespace inventory

| Namespace | Workload / role | Responsibility | Lifecycle |
|---|---|---|---|
| `p10-mcp-gateway` | NGINX; `mcp-gateway-sa` | Edge certificate verification, header sanitation, request guards, trusted upstream mTLS | Operational Deployment |
| `p10-mcp` | MCP; `mcp-server-sa` | Typed request, token/peer/certificate validation, policy enforcement and fixed dispatch | Operational Deployment |
| `p10-pki` | OpenBao; `pki-sa` | Bounded issuance and signed CRL; offline root custody outside the cluster | Operational Deployment |
| `p10-identity` | Keycloak; `identity-sa` | Machine-to-machine OAuth issuer and public JWKS | Operational Deployment |
| `p10-policy-system` | OPA; `opa-sa` | Deterministic principal/tool/resource/action policy decisions | Operational Deployment |
| `p10-falcon` | Falcon; `falcon-sa` | Simulated business application, receipts | Operational Deployment |
| `p10-lindworm` | Lindworm; `lindworm-sa` | Independent simulated application, receipts | Operational Deployment |
| `p10-observability` | MCP-facing probes; **separate** Vertex-only `vertex-probe-sa` | Client tests and bounded historical evidence analysis | Finite Jobs, not a continuous monitoring daemon |
| `p10-security-testing` | Untrusted test probes | Attempt prohibited connections and observe rejection | Disposable Jobs |

Each namespace has a default-deny ingress/egress baseline, restricted Pod Security settings, ResourceQuota and LimitRange. Workloads use individually scoped service accounts and avoid unnecessary Kubernetes API token mounting. Actual KSA, Pod labels and security settings are defined by the gate manifests, not by this table.

### 3.2 Observability does not mean unlimited access

In the same namespace, Gate09 selects distinct Pod roles:

- `project=project10,p10-gate09-role=agent`: MCP-facing profile; can initiate three network paths only.
- `project=project10,p10-gate09-role=vertex`: cloud inference profile; can initiate metadata and the approved Google API VIP paths only.
- The disposable `p10-security-testing` untrusted profile uses `p10-gate09-role=untrusted`.

A Pod name, namespace label or service account name is not sufficient by itself to confer the complete trust profile. Protect deployment and label mutation RBAC, admission and effective cloud IAM. Giving a workload both role permissions would undermine the isolation this lab is teaching.

## 4. Exact communication registry

These are the eleven allowed logical connection classes from Gate09. All other listed class pairs are denied.

| # | Source | Destination | Port | Purpose and applicable controls |
|---|---|---|---|---|
| 1 | Agent | Gateway | 443 Service → 8443 Pod | TLS 1.3 mTLS, bearer token; bounded gateway request |
| 2 | Agent | PKI | 8200 | TLS-verified, scoped OpenBao AppRole for CSR-only enrollment |
| 3 | Agent | Identity | 8443 | HTTPS OAuth client credentials; own client secret |
| 4 | Gateway | MCP | 8443 | Distinct mTLS session, independently authenticated upstream peer; sanitized forwarded client identity |
| 5 | MCP | PKI | 8200 | TLS-verified signed CRL retrieval, strict revocation check |
| 6 | MCP | Identity | 8443 | HTTPS issuer/JWKS verification for JWT |
| 7 | MCP | OPA | 8443 | Authenticated mTLS policy input; strict response contract |
| 8 | MCP | Falcon | 8080 | Fixed private HTTP simulation route; only after explicit policy allow |
| 9 | MCP | Lindworm | 8080 | Fixed private HTTP simulation route; only after explicit policy allow |
| 10 | Vertex-only | Google API VIP | 443 | Approved API route, WIF credentials and scoped Gemini inference IAM |
| 11 | Vertex-only | GKE metadata | canonical TCP 80 | Obtain short-lived workload identity credentials; dataplane-specific transport ports |

Note that Falcon and Lindworm use private HTTP in this teaching implementation. The architecture does **not** claim encryption on every hop. A production adaptation should evaluate backend mTLS and application-level authorization separately.

## 5. Namespace communication permission matrix

This is the expected final matrix in [Gate09](gate09/README.md), transcribed without adding new permissions. It is not a measured result.

**A = allowed new connection; D = denied new connection.**

| Source profile | Gateway 443/8443 | MCP 8443 | PKI 8200 | Keycloak 8443 | OPA 8443 | Falcon 8080 | Lindworm 8080 | Google API VIP 443 | Metadata 80 |
|---|---|---|---|---|---|---|---|---|---|
| Agent | A | D | A | A | D | D | D | D | D |
| Gateway | D | A | D | D | D | D | D | D | D |
| MCP | D | D | A | A | A | A | A | D | D |
| PKI | D | D | D | D | D | D | D | D | D |
| Identity | D | D | D | D | D | D | D | D | D |
| OPA | D | D | D | D | D | D | D | D | D |
| Falcon | D | D | D | D | D | D | D | D | D |
| Lindworm | D | D | D | D | D | D | D | D | D |
| Vertex-only | D | D | D | D | D | D | D | A | A |
| Untrusted | D | D | D | D | D | D | D | D | D |

There are 11 allowed and 79 denied cells. Gate09 expands this to actual Service and Pod IP tests: 10 source profiles × (7 Service IPs + 7 Pod IPs + 2 platform destinations) × 2 observations = **320 TCP observations**. Passing the live test matters more than counting YAML files. DNS failure or a connection refused by an absent listener does not establish that NetworkPolicy blocked the route.

### Constrained platform exceptions

- DNS: gateway, MCP, agent and Vertex-only only, using verified Gate01 DNS configuration. The CNI/node-local DNS configuration matters.
- GKE WIF: the client endpoint is 169.254.169.254:80. Gate09 uses the correct metadata network allowances for Dataplane V2 (169.254.169.254/32, TCP 80 and 8080) or supported non-Dataplane V2 (169.254.169.252/32, TCP 987 and 988).
- Google API VIP: use Gate01's reviewed private/restricted Google API DNS/VIP and routing. An allowed VIP is not intrinsically a Gemini-only endpoint; cloud IAM and approved model/location remain essential.

Standard NetworkPolicies are additive. An accidental broad allow can undo a restrictive intent. NetworkPolicy is primarily L3/L4 reachability, not verification of domain names, HTTP methods, certificates or tool arguments. Inspect effective policy, including the actual CNI implementation. Do not add public LoadBalancers, NodePorts, Ingress, unrestricted NAT egress or broad namespace trust to fix a failed test.

## 6. Follow a request: identity, decisions and dispatch

```mermaid
sequenceDiagram
    participant A as Agent / observability
    participant B as OpenBao / pki
    participant K as Keycloak / identity
    participant G as NGINX / gateway
    participant M as MCP / PEP
    participant O as OPA / PDP
    participant F as Authorized backend
    A->>B: CSR + bounded enrollment credential
    B-->>A: Short-lived signed public certificate
    A->>K: OAuth client credentials
    K-->>A: Access token
    A->>G: TLS 1.3 mTLS + bearer + MCP request
    G->>G: Verify edge cert; replace identity headers
    G->>M: Separate verified mTLS + trusted identity metadata
    M->>B: Obtain/verify signed CRL
    M->>K: Verify JWT using approved JWKS
    M->>M: Validate typed request; map certificate and token principal
    alt Invalid, expired, revoked or mismatched identity
        M-->>G: Reject; no backend dispatch
        G-->>A: Denial
    else Valid identity and request
        M->>O: Typed principal/tool/resource/action over mTLS
        alt Explicit valid allow
            O-->>M: Allow
            M->>F: One approved fixed-route operation
            F-->>M: Correlated receipt
            M-->>G: Result
            G-->>A: Result
        else Deny, unavailable or invalid decision
            M-->>G: Fail closed; no backend dispatch
            G-->>A: Denial / controlled error
        end
    end
```

This logical sequence illustrates the trust checks; implementation caching and exact internal check order follow the gate code. The gateway rejects invalid edge certificates before forwarding. NGINX terminates edge TLS and starts a separate upstream connection: no claim of transparent end-to-end TLS. It replaces spoofable identity headers, and MCP trusts forwarded identity only from the authenticated enrolled gateway.

OAuth adds a logical principal. MCP validates signature, issuer, audience, scope, subject/client identity and expiry, and independently checks certificate identity against the approved directory. Matching certificate and token identities is not a claim of RFC 8705 cryptographic proof-of-possession binding.

### The deterministic governance core

| Responsibility | Implementation |
|---|---|
| Typed policy input | Pydantic contracts; trusted identity derived from validated credentials, not user-supplied claims |
| Decision | OPA PDP, explicit grants and default deny |
| Enforcement | MCP PEP; malformed/missing/unavailable PDP result fails closed |
| Execution | Fixed dispatcher; one permitted backend operation, never arbitrary URLs or commands |
| Verification | Correlated decision/request/receipt evidence; denied requests must have zero backend dispatch |

A model is not involved in this decision. Changing a prompt must never change a principal's authorization.

**Example:** a correctly enrolled Falcon client may call its permitted Falcon read operation, but a request for an ungranted Lindworm operation is denied. Even though MCP can reach both backends at the network layer, a client cannot turn that reachability into permission.

## 7. Certificate lifecycle and trust boundaries

[Gate03](gate03/README.md) establishes offline roots and distinct online issuing trust. [Gate05](gate05/README.md) separates edge and upstream transport identities. [Gate08](gate08/README.md) demonstrates real key regeneration.

```mermaid
flowchart LR
    R["Offline roots<br/>operator custody"]
    B["OpenBao<br/>bounded issuing profiles"]
    A["Enrolled client Job<br/>generate fresh P-384 key locally"]
    G["Gateway<br/>verify new leaf"]
    M["MCP<br/>verify identity and signed CRL"]
    R -->|"sign CA chain"| B
    A -->|"public CSR only"| B
    B -->|"signed 7-min leaf"| A
    A -->|"new TLS session"| G
    G -->|"independent mTLS"| M
    M -->|"check revocation"| B
```

| Credential | Lifecycle in this lab |
|---|---|
| Falcon and Lindworm edge clients | New P-384 private key at five-minute target; seven-minute cert validity; planned two-minute overlap |
| Six infrastructure transport leaves | Independent 30-minute certificates; controlled refresh as required before later gates |
| OpenBao bootstrap listener and CA hierarchy | Separate lifecycle and protected custody; not five-minute rotation |
| OAuth logical identity | Stable authorized client identity; not determined by changing cert serial |

The rotator generates a private key locally, submits only the CSR, validates the signed leaf, atomically activates the pair, and loads a new TLS context. Gate08 deliberately retains limited old material for overlap/expiry/revocation tests; private keys and secrets never belong in Git or the evidence archive.

The cadence is a lab policy, not proof that AI has broken a cryptographic algorithm. A new certificate signed for the old public key is renewal, **not key regeneration**. Verify distinct public-key fingerprints (SPKI SHA-256), expiry and revocation behavior, not just timestamps on certificates.

## 8. AI security intelligence (Gate11)

The inference role is deliberately separated from the runtime request flow. The inputs are operator-collected, verified historical Gate01–10 reports and configuration lineage. Gate11's mock synthetic incident is test-only. Sanitized numeric facts are projected to the analysis workload; there is no new direct connection from runtime namespaces to the inference Job.

```mermaid
flowchart TD
    E["Operator-collected Gate01–10 evidence<br/>actual reports + SHA256 + lineage"]
    S["Synthetic incident<br/>mock only"]
    P["Independent checks + Pydantic<br/>sanitized numeric facts"]
    D["Deterministic severity and source verdict"]
    subgraph OBS["p10-observability / vertex-only Job"]
        L["LangGraph<br/>stage state and review interrupt"]
        C["CrewAI<br/>bounded assignments"]
        A["Certificate Guardian"]
        B["Gateway Telemetry Analyst"]
        M["MCP Guardian"]
        R["Risk & Compliance Analyst"]
        T["Remediation Advisor"]
        Q["SQLite checkpoint + invocation ledger<br/>private PVC / single writer"]
        Z["Pydantic recommendation codes<br/>and exact fact citations"]
        H["Human acknowledge or reject"]
        L --> C
        C --> A & B & M
        A & B & M --> R
        R --> T
        T --> Z
        L <--> Q
        Z --> H
    end
    E --> P
    S --> P
    P --> L
    P --> D
    D --> Z
    C -->|"WIF + private API / 443"| V["Vertex AI / Gemini"]
    R --> V
    T --> V
    H --> O["Offline dashboard / textfile metrics / handoff draft<br/>execution_authorized=false"]
    classDef safe fill:#e3f5ed,stroke:#087d78,color:#133047
    classDef caution fill:#fff3dc,stroke:#9a601a,color:#133047
    class P,D,Z,O safe
    class H,Q caution
```

### Specialist roles and business value

| Specialist | What it reviews | Result / team |
|---|---|---|
| Certificate Guardian | Rotation, expiry and CRL evidence counts | PKI investigation priority |
| Gateway Telemetry Analyst | Gateway receipts, connection observations and synthetic errors | Platform / SRE network triage |
| MCP Guardian | Identity mismatches, policy decisions, dispatch evidence | AI platform authorization triage |
| Risk & Compliance Analyst | Scoped facts and previous validated choices | Ranked evidence gaps for security and audit |
| Remediation Advisor | Validated recommendations and fact citations | Proposed human-reviewed next steps for an incident/change owner |

**CrewAI** coordinates bounded assignments and specialist roles. **LangGraph** owns workflow state, checkpoints, resumption and human review. **Pydantic** validates both input facts and model responses. **Vertex AI / Gemini** provides inference, not authorization.

Gate11 constrains inference to five logical invocation slots, scopes recommendation codes and validates exact fact citations. It never sends raw logs, request UUIDs, JWTs, credentials, certificates or arbitrary payloads to the model. Ambiguous or malformed inference is degraded, not permission. The checkpoint database is workflow state, not the authoritative business evidence store. The output is an offline dashboard, metrics and a draft handoff; no automatic Jira/Slack API call, policy change or remediation is performed.

Bedrock/Claude is an explicit alternative configuration, not a fallback that would widen egress or IAM. EKS deployment, Pod Identity or IRSA, approved AWS network endpoints and a separately proven permission matrix are future parity work. Claude Code is a development assistant, not a privileged runtime agent.

## 9. Independent security assurance (Gate12)

```mermaid
flowchart TD
    A["Accepted historical Gates01–09"]
    B["Fresh Gate10 live probes<br/>independent replay / validator"]
    C["Fresh Gate11 live inference and human review<br/>independent replay / validator"]
    M["Explicitly labeled mock + fixture evidence"]
    I["Stable operational inventory<br/>and read-only snapshots"]
    subgraph OP["Reviewer workstation — no runtime deployment"]
        V["Gate12 deterministic reconciler"]
        D{"Mandatory checks pass?"}
        E["Reports / hashes / JUnit / HTML"]
        H{"Instructor accepts SpeechOPS<br/>and residual risks?"}
        F["FAIL or INCONCLUSIVE<br/>do not promote"]
        P["Bounded lab acceptance<br/>Jira evidence and approved cleanup"]
        V --> D
        D -->|"yes"| E --> H
        D -->|"no"| F
        H -->|"yes"| P
        H -->|"no"| F
    end
    A & B & C & M & I --> V
```

Open the two-hour assessment session **after Gate09 promotion and before fresh Gate10 probe Jobs**. Prepare the Gate11 image and mock exercises before the window. Capture fresh Gate10 evidence while Jobs/logs still exist, then perform and review Gate11 and capture its evidence while those Jobs/logs/PVC exist. Follow the Gate12 README for cleanup and final sign-off within the window.

The independent reviewer reconciles actual observed behavior, report bytes, SHA-256 sidecars, lineage, workload inventory, live evidence and reviewer decisions. A hash sidecar detects byte changes; it is not a digital signature or immutable independent attestation. A running Pod or successful model answer is not enough. Historical, fresh and synthetic results must remain distinguishable. Gate12 makes no model call and introduces no privileged K8s workload. PASS is scoped lab acceptance, not certification, continuous monitoring or proof of future security.

## 10. How the architecture grows gate by gate

| Gate | Adds to the architecture | Read |
|---|---|---|
| 01 | Namespaces, workload identities, RBAC, default-deny baseline, GKE/Vertex validation | [Environment preparation](gate01/README.md) |
| 02 | Private MCP service and Falcon/Lindworm simulations | [MCP server](gate02/README.md) |
| 03 | PKI and issuing trust | [PKI foundation](gate03/README.md) |
| 04 | NGINX edge mTLS | [Private mTLS gateway](gate04/README.md) |
| 05 | Independent verified upstream mTLS | [Trusted upstream](gate05/README.md) |
| 06 | Keycloak OAuth and certificate-to-client mapping | [Identity federation](gate06/README.md) |
| 07 | OPA PDP, typed MCP PEP and fail-closed dispatch | [Deterministic authorization](gate07/README.md) |
| 08 | Five-minute real edge key regeneration and revocation proof | [Rotation](gate08/README.md) |
| 09 | Exact network matrix, RBAC/IAM/admission and guardrails | [Isolation and hardening](gate09/README.md) |
| 10 | Threat model, local fixtures and fresh live regression | [Security testing](gate10/README.md) |
| 11 | CrewAI + LangGraph + Pydantic, scoped Vertex inference, review | [Security intelligence](gate11/README.md) |
| 12 | Independent end-to-end evidence reconciliation and sign-off | [Security assurance](gate12/README.md) |

Deploy in this order, following the root README and each gate's preconditions. Earlier gate states intentionally differ from the final diagram. Do not blindly apply all YAML from every gate; promotion replaces earlier staged resources and preserves required evidence.

## 11. SpeechOPS — explain the picture in an interview

Practice without Claude Code or a prepared script. Draw the GKE boundary and all nine namespaces. Add the two observability roles separately. Explain:

1. Why did you separate gateway and MCP namespaces? Describe default-deny and the narrow gateway-to-MCP connection.
2. Why does mTLS not replace OAuth? Distinguish encrypted workload transport from logical client identity.
3. What prevents Falcon from directly reaching Lindworm? Distinguish a denied network bypass from a denied tool operation through MCP.
4. What happens if OPA, the CRL service or token validation fails? Explain fail-closed behavior without turning off a security control.
5. Why can the analysis agent contact Gemini but not the MCP gateway? Identify the Pod role, WIF route and IAM.
6. What is the difference between key renewal and genuine key regeneration? Explain the five-minute target, independent SPKI changes, overlap and longer-lived infrastructure certificates.
7. Why do CrewAI, LangGraph and Pydantic have different jobs? Where is the deterministic decision made?
8. How would you convince a CISO that forbidden access was actually denied? Give one positive and one negative test, one receipt correlation, and an independent observation.
9. What does the lab **not** prove? Discuss untested AWS parity, backend HTTP, limited live assessment windows and no continuous monitoring.
10. What would you change for production? Justify a scoped extension rather than simply adding privileges.

A successful answer identifies the threat, the trust boundary, the relevant control, the observable evidence and the business impact.

## 12. Expansion opportunities — design before deployment

This is a platform students can extend; the current permissions are not an obstacle to creativity.

| Future extension | Design requirement before adding a route |
|---|---|
| Continuous certificate and gateway monitoring | Introduce a dedicated least-privilege collector and validated event contract; avoid giving inference access to PKI secrets |
| Prometheus/Grafana, Cloud Logging or Datadog | Separate ingestion/retention and read-only dashboards; redact sensitive identity and request data |
| Jira / Slack integration | Dedicated outbound notification identity, approved egress, deduplication and human-reviewed ticket content |
| Backend mTLS | Independent certificates, peer authorization, rotation and failure tests |
| Remote MCP client access | Reviewed ingress architecture, identity and TLS; do not expose internal MCP or OpenBao directly |
| Multi-cloud parity | Separate approved EKS identity, CNI, PKI, Bedrock IAM and network validation; retain distinct trust profiles |

Before implementing: write the use case, enumerate changed permissions, threat-model the new path, define typed data, identify failure behavior, add positive and negative tests, update the matrix and obtain approval. The next version should increase business value without silently increasing trust.

**Implementation authority:** the individual gate manifests, scripts and READMEs remain the source of truth for deployment. This architecture document and its visual reference are teaching artifacts derived from that implementation; no live cluster, cloud API or security acceptance was executed in creating them.
