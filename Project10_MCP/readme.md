# Project 10 — Secure Agentic AI and MCP Gateway on Kubernetes

**Daneel Center of Cloud, AI & DevOps | Kubernetes / AI Platform Security Engineering**

**Primary implementation:** Google Kubernetes Engine (GKE) + Vertex AI (Gemini)  
**Optional extension:** Amazon EKS + Amazon Bedrock (Claude); not deployed or certified by this lab  
**Project tracking:** [KONG-55 — Project 10 foundation](https://theowaf.atlassian.net/browse/KONG-55)

## 1. What problem are we solving?

Imagine a company that has built AI agents capable of accessing internal applications. The agents can discover tools, request information and suggest actions. But the company has several questions:

- How does the platform know which workload is connecting?
- How do we keep AI-facing services private and encrypt connections?
- How do we allow one agent to access one application without allowing access to every application?
- What happens when credentials expire, a policy service fails or an AI model produces an incorrect recommendation?
- What evidence can we show a security engineer, an auditor or the CISO?

Project 10 builds a miniature enterprise AI platform to answer those questions. Students first establish the Kubernetes environment, then build a private Model Context Protocol (MCP) service, add identity, trust and policy enforcement, introduce short-lived certificate rotation, harden the network, and finally add an agentic security intelligence layer. The last gate independently tests that the security controls work.

**The governing principle: AI analyzes and recommends. Deterministic controls authorize and enforce. Humans retain change authority.**

The workload examples, Falcon and Lindworm, are fictional application simulations. Their reads, writes and restart requests operate on synthetic data or counters. They are not access to real cloud infrastructure, administrative shells or customer systems.

## 2. Learning objectives and career value

By the end of a successfully deployed and accepted project, students should be able to:

1. Design a private, least-privilege Kubernetes application with multiple trust boundaries.
2. Implement and troubleshoot an MCP server, client, gateway and fixed backend dispatcher.
3. Explain PKI, certificate chains, separate TLS identities, mutual TLS, renewal, real key regeneration and revocation.
4. Integrate machine-to-machine OAuth, validate access tokens, and authorize each MCP tool/resource with OPA.
5. Prove network isolation and effective permissions using observed behavior rather than merely pointing to YAML.
6. Use Pydantic, CrewAI and LangGraph for controlled, typed, multi-agent security analysis.
7. Integrate a cloud model using managed identity, bounded inference, durable workflow state and human review.
8. Produce independently verified security evidence and explain the scope, operational limitations and business value.

These skills are relevant to interviews for AI Platform Engineer, Kubernetes/Platform Engineer, Cloud Security Engineer, DevSecOps Engineer, AI Security Engineer and Security Automation Engineer roles. This is not a claim that completing one lab establishes senior-level expertise or guarantees employment; students must develop the ability to explain, troubleshoot and extend the design.

## 3. Final reference architecture

The diagram shows the **target state after Gates 09–11**. Earlier gates deliberately introduce components incrementally inside an isolated classroom environment.

```mermaid
flowchart LR
    A["MCP-facing client<br/>Falcon or Lindworm identity"] -->|"TLS 1.3 + bearer token"| G["NGINX<br/>mTLS gateway"]
    A -->|"OAuth client credentials"| K["Keycloak<br/>OAuth issuer"]
    A -->|"Independent CSR enrollment"| B["OpenBao PKI<br/>client and infrastructure CAs"]
    G -->|"Independent upstream mTLS<br/>verified edge identity"| M["MCP server<br/>Pydantic + deterministic PEP"]
    M -->|"Verify issuer / JWKS"| K
    M -->|"Signed CRL"| B
    M -->|"Typed policy input over mTLS"| O["OPA PDP<br/>explicit allow / default deny"]
    M -->|"Authorized fixed route only"| F["Falcon simulation"]
    M -->|"Authorized fixed route only"| L["Lindworm simulation"]
    G --> E["Sanitized logs, decisions, receipts<br/>accepted assessment evidence"]
    M --> E
    F --> E
    L --> E
    E --> V["Evidence projection<br/>Pydantic"]
    V --> S["CrewAI specialist coordination<br/>LangGraph workflow and checkpoints"]
    S -->|"Inference-only WIF and approved API route"| X["Vertex AI / Gemini"]
    S --> H["Human review<br/>dashboard and handoff draft"]
    X -. "Optional explicit alternative; not fallback" .-> AWS["Bedrock / Claude<br/>EKS parity NOT TESTED"]
    E --> Q["Independent Gate12 validator"]
    H --> Q
    Q --> J["Instructor acceptance<br/>JSON, hashes, reports, Jira"]
    A -. "Direct access denied" .-> F
```

**Read the diagram carefully:**

- The MCP-facing identity and the Vertex-only analysis workload are different trust profiles. The MCP-facing client does not inherit cloud inference permissions; the inference workload cannot reach MCP, PKI or the backend services.
- NGINX terminates edge TLS and establishes a separate upstream TLS session. It is a trusted intermediary, not transparent end-to-end TLS.
- OPA is the policy decision point (PDP); the MCP application is the policy enforcement point (PEP). The MCP server dispatches only after a valid explicit allow. This is the lab's deterministic governance boundary.
- The fixed Falcon/Lindworm backend simulation hops use private HTTP. The lab does not claim that every network hop is encrypted.
- Gate11 consumes validated historical assessment evidence and a clearly labeled synthetic incident in mock mode. It is not a continuous telemetry platform or an automated remediation system.
- Gate12 runs independently on the instructor/operator workstation, not as another privileged Kubernetes workload.

## 4. Prerequisites

### Existing infrastructure (before Gate 01)

- An authorized, isolated student GCP project and GKE cluster, with existing Terraform-managed remote state, VPC, subnets and networking. Gate01 does not recreate the base infrastructure.
- GKE Workload Identity Federation and supported NetworkPolicy enforcement (Dataplane V2 or enabled NetworkPolicy); Linux nodes, sufficient capacity for the lab workloads, and an approved storage class.
- Vertex AI API enabled, approved Gemini model and location, sufficient quota and billing approval.
- Approved private Google API DNS/VIP configuration, Private Google Access routing as required, and Artifact Registry Docker repository. The narrow inference egress policy requires the approved DNS and route configuration; enabling an API does not itself establish network reachability.
- Dedicated lab environment. Do not deploy these intentionally staged or fault-injection exercises into production, shared customer environments, or Project 9 namespaces.

### Workstation and privileges

- Git, Bash on Linux/WSL (recommended for the full project), Python 3.12 and pip/venv, kubectl with GKE authentication plugin, gcloud, Terraform, Docker/buildx and an approved local OPA CLI for the Gate07 policy tests.
- Claude Code with an approved account is recommended for the guided exercises; students must demonstrate independent understanding without AI-generated speech.
- Separate operator and reviewer responsibilities. The operator has only approved deployment and PKI ceremony access. The reviewer has inventory/log inspection, delegated impersonation/dry-run and relevant GCP read access for testing. Runtime identities do not inherit reviewer or operator authority.
- Local protected storage outside Git for CA custody and temporary credentials; use the original public certificate/identity evidence paths required by later gates.
- Correct project, location, context, model and image architecture confirmed. No static service-account JSON keys, unapproved credentials or automatic cross-cloud failover.

### Before proceeding

Use each Gate's pinned requirements and image references. Review software versions, provenance and approved image digests before a deployment. The full project uses separate Python virtual environments where dependencies differ, particularly Gate10 and Gate11 (CrewAI/Pydantic constraints). Do not install all requirements into one global interpreter or relax dependency pins to obtain a PASS.

Expect cloud infrastructure, disk, registry and approved Vertex inference charges. The labs do not require a paid Datadog subscription. Review cost and capacity before beginning; remove disposable resources under approved cleanup procedures.

## 5. Repository structure

Students working from this repository can simply `git clone https://github.com/BalericaAI/kubernetesclass.git` and work inside `Project10_MCP/` — the twelve gate directories are already siblings there. If you instead received the gates as separate ZIP archives, extract all twelve into the **same project root** so the gate directories are siblings. Either way, do not leave a second nested project folder or rename the gate directories; validators locate predecessor evidence relative to these paths.

```text
Project10_MCP/
├── readme.md
├── gate01/   Environment Preparation
├── gate02/   Private MCP Server Foundation
├── gate03/   PKI Foundation
├── gate04/   Private mTLS Gateway
├── gate05/   Trusted Upstream Communication
├── gate06/   OAuth and Identity Federation
├── gate07/   Deterministic MCP Authorization
├── gate08/   Automated Certificate Rotation and Key Regeneration
├── gate09/   Network Isolation and Hardening
├── gate10/   Threat Modeling and Security Testing
├── gate11/   Agentic Security Intelligence
└── gate12/   Automated Security Assurance
```

Every gate has its own README, SpeechOPS, Claude Code guidance, Jira stories, local validation notes, cleanup procedure, and validation script. Additional folders vary with the implementation: config, scripts, tests, kubernetes, policies, Terraform, source code, evidence and examples. The individual Gate README is authoritative for exact CLI arguments, file names, deployment manifests and timeout values; this root document is the deployment plan and competency guide.

### Standard gate procedure

1. Read the Gate README and prerequisite checks. Review the code and security boundary before deployment.
2. Confirm approved cloud account, Kubernetes context, state, real configuration and predecessor evidence.
3. Run local tests, prepare approved images, render and inspect actual manifests. When certificates are time-limited, finish preparation before issuance.
4. Deploy only the documented resources in the documented order. Confirm readiness and execute positive and negative tests.
5. Run the gate's independent validator before deleting its test resources. Preserve actual report bytes, configuration, SHA-256 sidecars and relevant public evidence.
6. Review failures, limitations and SpeechOPS. Promote only after live PASS and appropriate human review. Follow promotion-specific cleanup, not full teardown.
7. Update the relevant Jira stories after evidence review. Do not close a story simply because code was generated or a Pod is Running.

## 6. Order of deployment — all twelve gates

| Order | Gate and walkthrough | Depends on | Deployment objective | Acceptance checkpoint |
|---|---|---|---|---|
| 01 | [Environment Preparation](gate01/README.md) | Existing Terraform/GKE/Vertex | Establish namespaces, WIF, RBAC and network baseline | Real CNI and Gemini probe pass |
| 02 | [Private MCP Server Foundation](gate02/README.md) | 01 | Deploy private MCP plus Falcon and Lindworm | Real SDK calls, isolation and receipts |
| 03 | [PKI Foundation](gate03/README.md) | 02 | Offline roots, OpenBao, client and infrastructure CAs | Actual issuance, trust and custody checks |
| 04 | [Private mTLS Gateway](gate04/README.md) | 03 | NGINX authenticates client certificates | Valid client succeeds; missing, wrong and expired certs denied |
| 05 | [Trusted Upstream Communication](gate05/README.md) | 04 | Replace gateway-to-MCP HTTP with separate verified mTLS | Enrolled peer succeeds; another peer and direct bypass denied |
| 06 | [OAuth and Identity Federation](gate06/README.md) | 05 | Keycloak, client credentials, JWT validation and mapped identity | Correct certificate/token identity accepted; mismatches rejected |
| 07 | [Deterministic MCP Authorization](gate07/README.md) | 06 | OPA PDP, typed PEP, explicit principal/tool/resource grants | Permission matrix, zero denied dispatch, failure and recovery |
| 08 | [Automated Certificate Rotation and Key Regeneration](gate08/README.md) | 07 | Five-minute edge client rekeys and revocation enforcement | Nine distinct public keys, real expiry/revocation and recovery |
| 09 | [Network Isolation and Hardening](gate09/README.md) | 08 | Exact network matrix, gateway guardrails, RBAC/IAM/admission | 320 TCP observations plus independent hardening checks |
| 10 | [Threat Modeling and Security Testing](gate10/README.md) | 09, Gate12 session opened | Threat register, fixtures and fresh live regression | 29 fixture cases; 12 live traces, 8 decisions, 4 receipts, 32 TCP observations |
| 11 | [Agentic Security Intelligence](gate11/README.md) | 10 accepted and captured | Bounded CrewAI specialists, LangGraph state, Gemini, human review | Five real Vertex assessments, no execution permission |
| 12 | [Automated Security Assurance](gate12/README.md) | 01–11 + staged captures | Independent evidence verification, final drift assessment and acceptance | Live PASS plus instructor sign-off |

Earlier dependencies are cumulative. The next gate consumes the canonical earlier reports and configurations, not just the immediately preceding deployment.

### Gate 01 — Establish the environment

Follow the existing Terraform state's reviewed IAM changes for the dedicated inference-only workload identity. Build and push the small probe image; configure the real GKE context and approved Gemini model. Run preflight, apply the baseline, test allowed and denied network paths, and run the Vertex probe.

The baseline creates these nine namespaces:

| Namespace | Responsibility |
|---|---|
| `p10-mcp-gateway` | NGINX edge gateway |
| `p10-mcp` | MCP, typed dispatch, policy enforcement |
| `p10-pki` | OpenBao PKI |
| `p10-identity` | Keycloak OAuth issuer |
| `p10-policy-system` | OPA decision service |
| `p10-falcon` | Falcon simulated application |
| `p10-lindworm` | Lindworm simulated application |
| `p10-observability` | MCP-facing probes and separate inference-only profile |
| `p10-security-testing` | Temporary security assessment workloads |

Keep namespaces, quotas, LimitRanges, restricted Pod Security labels, dedicated service accounts, default-deny policies, approved probe image and the intended Vertex WIF binding for later Gate09/11/12 use. Follow [Gate01 cleanup](gate01/cleanup.md) to remove probes, not foundational infrastructure.

### Gate 02 — Deploy the application first

Build the shared MCP simulation image and deploy the two private backends before the MCP service. Use temporary test policies to prove discovery and tool calls over Streamable HTTP, schema validation, fixed routing and backend receipt correlation. The five tools are `get_kingdom_status`, `list_kingdom_services`, `read_kingdom_data`, `write_kingdom_data`, and `request_kingdom_restart`.

The last two simulate state changes only. At this stage plaintext private HTTP and limited label-based testing are deliberate transitional behavior: no public listener, real data or general user access. Promote by removing test-specific MCP ingress and keeping the backend Deployments, Services and permanent MCP-to-backend rules.

### Gate 03 — Establish the PKI foundation

Perform the offline root and separate bootstrap trust ceremonies. Deploy private OpenBao with persistent storage, initialize/unseal once, and create distinct client and infrastructure issuing CAs using signed CSRs. Verify certificate profiles, chain and proof of possession using independent issuance tests.

Keep public trust artifacts and protected root custody, issuer state/PVC, listener and original fingerprints. Deactivate temporary issuance credentials and stop operator port-forwarding when finished. Do not reinitialize the CA to recover an unready Pod.

### Gate 04 — Deploy the edge mTLS gateway

Prepare and review the NGINX unprivileged image/config first. Stage the genuinely expired negative-test fixture, then issue fresh client/server leaves. Create the scoped TLS Secrets and deploy a private ClusterIP gateway on service port 443, container port 8443. Execute the actual MCP SDK positive test plus missing/wrong/expired certificate and network-denial cases.

This is **edge mTLS only**. The private upstream hop remains HTTP until Gate05. Retain the gateway and permanent gateway-to-MCP policies after removing probe objects and temporary ingress.

### Gate 05 — Authenticate the upstream independently

Issue fresh distinct edge and upstream leaf pairs. Change the upstream provider to native TLS, verify the exact enrolled gateway certificate in MCP, strip untrusted identity headers at the gateway and forward verified identity only across the mutually authenticated hop. Prove a validly signed but unenrolled peer cannot connect as the trusted gateway.

The controlled cutover never restores plaintext to force a PASS. Keep the operational Secrets/configuration and permanent policies; remove temporary direct-probe permissions.

### Gate 06 — Add OAuth identity

Prepare the Keycloak realm and stable client/subject-to-SAN directory before fresh certificate issuance. Deploy the private TLS issuer, then upgrade gateway and MCP token validation. Verify signature, exact issuer, audience, expiry, scope and enrolled subject/client binding before dispatch. Test a valid token paired with the wrong certificate identity as well as invalid/missing tokens.

Retain the reviewed realm Secret and original protected identity directory; subsequent gates depend on these identities. Keycloak is a single-replica classroom issuer with ephemeral storage, not a production HA identity platform. The lab matches certificate and token identity; it does **not** implement RFC 8705 sender-constrained access tokens or live Entra federation.

### Gate 07 — Implement deterministic governance

Prepare typed Pydantic policy contracts, OPA policy and local Rego tests. Deploy the private authenticated OPA decision service and update the MCP enforcement path. The 32-case tool/resource permission matrix expects 8 allows and 24 denies; test policy unavailability and malformed responses, restore approved OPA configuration and demonstrate recovery.

Do not let a model, token alone, tool discovery result or arbitrary request-supplied principal override OPA. Only a valid explicit allow may dispatch. Keep approved policy revision/configuration and restored normal policy service after cleanup. This OPA deployment evaluates MCP application authorization; it is not Gatekeeper admission control.

### Gate 08 — Rotate actual keys, not only certificates

Prepare two independent bounded OpenBao enrollments and refresh infrastructure leaves before starting the timed exercise. Separate tokenless Jobs generate new P-384 client keys locally, request signed CSRs, validate and atomically activate new pairs, then prove new mTLS handshakes. Rotation is targeted every 300 seconds, with a seven-minute client leaf lifetime.

The lab expects four initial generations per actor, three SPKI changes per actor and one fresh Falcon recovery key: nine distinct keys in total. Use the instructor-authorized fault procedure to test expiry, revocation, signed CRL checking, temporary PKI outage and restoration. Preserve the fault report, signed CRL and actual timing/receipt evidence.

**Scope:** only the two MCP-facing client profiles automate five-minute rekeying. Six server/upstream infrastructure leaves are separately refreshed with 30-minute credentials for the exercises. The OpenBao listener and CA keys have their own lifecycles. This cadence is a teaching decision, not proof against a cryptographic break.

Restore normal PKI ingress first, then remove temporary worker resources and retire enrollment. Retain public leaves/chain files and CA trust for Gate09/10 reconstruction.

### Gate 09 — Harden the platform and prove exact network paths

Re-enroll the bounded test identity, renew the required infrastructure certificates, and apply the reviewed policies and gateway rate/body/timeout guards. Test actual Service and Pod connectivity twice across the declared communication matrix, including the isolated Vertex-only egress route. Run effective RBAC, direct project-level IAM and server-side admission/quota checks. A TCP timeout alone cannot identify which specific rule dropped the packet; correlate with expected state and positive reachability.

The final communication profiles intentionally separate MCP-facing workloads from Vertex-only inference. Keep the hardened operational infrastructure and scoped agent policies; remove temporary probe Jobs and enrollment. Verify the original nine-namespace default-deny baseline remains intact.

### Gates 10–12 — Plan the final acceptance as one coordinated sequence

> **Read [Gate12 README](gate12/README.md) sections 4–10 before starting Gate10 live probes.** Gate12 is the last numbered gate, but its live acceptance session must open before the fresh Gate10 assessment. This is intentional: deleting Jobs/logs first or presenting stale reports later prevents independent verification.

Prepare Gate10 and Gate11 Python environments, Gate11's reviewed digest-pinned image and storage, local fixture/mock validations and instructor availability **before** opening the two-hour acceptance window. The clock for the Gate10 30-minute transport certificates is a separate, shorter constraint; issue them only at the documented step.

```mermaid
sequenceDiagram
    participant R as Reviewer / Gate12
    participant G as Gate10
    participant A as Gate11
    R->>R: Gate09 live PASS and promotion cleanup complete
    R->>R: Prepare images, environments and mock tests
    R->>R: begin: open fresh acceptance session
    G->>G: Fresh certificate refresh; deploy/run two probe Jobs
    G->>G: Independent live validator writes live.json
    R->>G: capture-gateway while Jobs and logs exist
    G->>G: Gate10 promotion cleanup after capture PASS
    A->>A: Deploy start Job; review and acknowledge
    A->>A: Independent live validator writes live.json
    R->>A: capture-intelligence before cleanup
    R->>R: final: compare source hashes, replay receipts and operational snapshot
    R->>R: Instructor SpeechOPS and signoff
    A->>A: Approved Gate11 cleanup and project handoff
```

#### Gate 10 — Threat modeling and security testing

Read [the threat model](gate10/threat-model.md) and typed threat register. Run 29 local fixture cases: 27 negative cases must result in zero backend calls, and two positive cases must dispatch once each. This uses real application validation code with mocked transports and is not cloud TLS or live policy evidence.

For the fresh live exercise, recreate the controlled enrollment, refresh six operational TLS leaves and run finite Falcon/Lindworm SDK probes. Verify positive own-kingdom reads, cross-kingdom denial, missing/malformed bearer rejection, forwarded identity handling, direct connection restrictions and recovery. The independent validator should observe 12 gateway request IDs, 8 policy decisions, 4 allowed backend receipts and 32 TCP observations with no denied dispatch.

**Before Gate10 cleanup**, the reviewer runs Gate12 `capture-gateway` using the same public certificate files, canonical reports and original identity directory. Once capture PASS, remove only the approved temporary resources per Gate10 promotion.

#### Gate 11 — Introduce agentic security intelligence

Validate the Gate01–10 live evidence chain, project approved facts into a strict Pydantic contract, deploy the inference-only Job with its existing WIF identity, and use Vertex Gemini for five bounded specialist analyses:

- Certificate Guardian
- Gateway Telemetry Analyst
- MCP Guardian
- Risk & Compliance Analyst
- Remediation Advisor

CrewAI coordinates fixed specialist tasks; LangGraph manages stage state, durable SQLite checkpoints, resumption and human review. The invocation ledger bounds logical inference attempts and avoids automatic retries of uncertain requests. Agents return scoped recommendation codes and fact citations, not executable instructions. Acknowledgement records human review, **not approval to execute remediation**.

Run the separate human-review acknowledgement Job, then the independent Gate11 live validator. Use the Gate12 `capture-intelligence` mode while the Jobs, logs and private PVC still exist. Do not clean up until the required captures and final review are complete. The optional Bedrock/Claude provider adapter is locally tested with a mocked SDK, not deployed to EKS.

#### Gate 12 — Independent automated assurance

Gate12 verifies previous reports and hashes, independently replays the two fresh live validators and compares measured job identity/timing and operational snapshots. It produces JSON, SHA-256 sidecars, Markdown, JUnit XML and a local HTML report. Human sign-off is a separate record bound to the exact final report.

Use the staged commands in [Gate12 README](gate12/README.md). For orientation, the full operating order is:

```bash
# From gate12, after preparing both earlier Python environments:
export ROOT="$(cd .. && pwd)"
export G10PY="$ROOT/gate10/.venv/bin/python"
export G11PY="$ROOT/gate11/.venv/bin/python"
unset PYTHONOPTIMIZE
python scripts/validate_gate12.py mock --gate10-python "$G10PY" \
  --gate11-python "$G11PY" --report evidence/mock.json

# After Gate09 promotion and BEFORE Gate10 live probe creation:
export SESSION="$PWD/evidence/session-$(date +%Y%m%dT%H%M%S)"
python scripts/validate_gate12.py begin --session "$SESSION" --student student01

# Follow Gate10 README; obtain live PASS and retain the test Jobs.
# Run capture-gateway with the actual public inputs from Gate12 README.
# After capture PASS, perform Gate10 promotion cleanup.
# Follow Gate11 README; obtain live PASS and retain Jobs/logs/PVC.
# Run capture-intelligence with the actual image/storage values.

python scripts/validate_gate12.py final --session "$SESSION" \
  --mock-report evidence/mock.json --report "$SESSION/final.json"
# Instructor: review actual evidence, score SpeechOPS, then follow signoff.
```

The commented steps intentionally refer to the detailed walkthroughs: this is not a one-shot deployment or a shell script that selects certificates, credentials, or images without review.

If an earlier Gate10/11 run was already cleaned up, preserve its historical evidence. A fresh capstone requires a clean instructor-approved course replay through Gate09 promotion, then new Gate10/11 runs; do not reuse completed Jobs or restore expired credentials to mimic a live result.

## 7. Evidence, security and promotion rules

Keep each previous gate's real local configuration and canonical evidence in the expected sibling directory:

```text
gateXX/
├── config/gateXX.local.json
└── evidence/
    ├── live.json
    └── live.json.sha256
```

In addition, retain the original public CA/leaf/chain files, protected identity directory records, Gate08 fault report and signed CRL, Gate10 threat register, Gate11 reviewed outputs, and Gate12 session, replay and acceptance records as the detailed labs specify. Preserve canonical names, original bytes, predecessor links and correct context. Archive prior runs in a protected separate location. No overwritten evidence or old example report treated as new live proof.

| Result | Meaning | Promotion |
|---|---|---|
| PASS | Required controls passed within the documented assessment scope | Eligible for review |
| FAIL | A required assertion contradicted expected behavior or evidence integrity failed | Stop, diagnose and rerun |
| INCONCLUSIVE | A required observation could not be obtained or verified | Stop, restore ability to measure and rerun |
| NOT_TESTED | Optional coverage was omitted (e.g. AWS parity) | No claim of coverage |

A mock PASS is a test of isolated logic; a historical live PASS refers to an earlier measurement window; a fresh live PASS refers to the new test run. Keep these distinctions in every report, demo and interview.

Never commit or send private keys, bearer tokens, enrollment credentials, OAuth secrets, unseal shares, kubeconfig credentials, raw prompts or private business data to Git, Jira or a model. Review even sanitized security/topology evidence before sharing. SHA-256 sidecars detect changes against a trusted expected hash, but they are not digital signatures or immutable storage. Retain approved lab evidence for one year; enterprise retention and access rules would be separately established.

Keep the operational security controls active during troubleshooting. Do not disable TLS verification, broaden ingress, add `cluster-admin`, switch providers automatically, or change expected results to turn a failure green. If a timed test fails, preserve the evidence, restore any explicitly approved fault and use the documented forward-recovery procedure under instructor review.

After final acceptance, follow [Gate12 cleanup](gate12/cleanup.md). A full Terraform teardown, PKI/PVC deletion or IAM removal is a separate approved infrastructure lifecycle action, not a generic gate cleanup.

## 8. Interview competencies — what students must be able to explain

Do not memorize definitions. For each gate, be ready to explain the **business problem**, the **trust boundary**, the **implementation**, a **failure mode**, the **evidence**, and one **production improvement**.

| Gate | Interview question | What a credible answer must cover |
|---|---|---|
| 01 | How did you restrict a Kubernetes workload that calls Vertex? | Terraform-managed infrastructure; WIF vs static keys; Kubernetes RBAC vs cloud IAM; exact egress and DNS; actual positive and negative tests. |
| 02 | What is MCP, and why is the server separate from the model and backend? | Client/server, tool discovery and invocation, structured arguments, Pydantic validation, fixed dispatch, receipts; discovery is not authority. |
| 03 | How would you build a trusted CA hierarchy? | Offline root, intermediates, leaf, CSR, private-key custody, SAN, EKU, CA constraints, validity, independent issuance checks. |
| 04 | What does mutual TLS provide beyond ordinary TLS? | Server and client proof of identity, CA/hostname verification, private key possession, edge rejection; encrypted transport is not tool permission. |
| 05 | Why do you need independent upstream mTLS? | TLS termination and re-encryption, actual peer identity, spoofed forwarded headers, trust boundary, pinned/enrolled peer, explicit fixed destinations. |
| 06 | How does your application authenticate an AI workload? | OAuth client credentials and JWT access token, issuer/audience/scope/time/subject, JWKS, identity-to-SAN mapping and replay limitations; no claim of RFC 8705 binding. |
| 07 | How do you prevent an authenticated agent from invoking a prohibited tool? | PEP/PDP, normalized principal/tool/resource, explicit grant, default deny, strict response contract, failure closes access, no denied dispatch. |
| 08 | How can you prove real key regeneration? | Fresh keypair and CSR, changed SPKI fingerprint (not merely serial), atomic activation, real handshakes, overlap, expiry, revocation, fault restoration. |
| 09 | How do you know isolation is actually enforced? | CNI, default deny, exact namespace/pod selectors, tested Service and Pod paths, RBAC impersonation, WIF/IAM scope, PSS, quotas, rate/body limits. |
| 10 | How would you validate a security architecture against threats? | Trust boundaries, STRIDE, OWASP LLM threat mapping, positive controls, negative tests, correlated IDs, expected dispatch inventory, recovery and residual risk. |
| 11 | Why use Pydantic, CrewAI and LangGraph together? | Typed evidence/outputs; bounded specialist coordination; durable stage state and human review; provider adapters; model output cannot override the deterministic decision. |
| 12 | How would you prove the architecture is secure to a CISO? | Independent validators, live vs mock evidence, unique Job identity/time, linked hashes, observed control behavior, drift checks, PASS/FAIL/INCONCLUSIVE and human acceptance. |

### Essential distinctions

| Concepts students must not confuse | Explanation |
|---|---|
| Authentication vs authorization | Who is connecting vs which action they may perform. |
| Kubernetes RBAC vs cloud IAM | Access to Kubernetes API resources vs access to cloud APIs such as Vertex AI. |
| NetworkPolicy vs mTLS vs OPA | Reachability vs encrypted peer authentication vs authorization of a tool/resource. |
| MCP server vs API gateway | MCP exposes structured tools/resources/prompts to clients; a gateway mediates network/application access and security controls. MCP does not replace identity or policy infrastructure. |
| Certificate expiry vs revocation | Automatic validity boundary vs an issuer's decision to invalidate a certificate before expiry, with relying-party enforcement. |
| Certificate renewal vs rekey | New certificate around an existing key vs a genuinely new private/public keypair. |
| JWT vs OAuth vs OIDC | Token format vs an authorization framework vs identity features layered over OAuth. |
| Input schema vs authorization | Valid arguments can still be unauthorized. |
| CrewAI vs LangGraph vs Pydantic | Task coordination vs durable workflow lifecycle vs data contracts; avoid competing orchestration loops. |
| LangGraph checkpoint vs audit store | Resumable workflow state is not the authoritative evidence/business database. |
| AI verdict vs deterministic decision | AI recommendations are advisory; enforcement requires an independent validated authorization decision. |
| Hash vs digital signature | Consistency against a trusted digest vs verification of the signer and signed content. |

### Practical interview troubleshooting exercises

An interviewer may not ask for definitions at all. They may present a failure and ask the student to investigate. Practice these in the approved isolated lab.

| Symptom | Where to begin | Show evidence, not guesses |
|---|---|---|
| Gateway cannot connect to MCP | Service/EndpointSlice, Pod readiness, NetworkPolicy, upstream cert/SNI | Actual endpoint and TLS checks; no plaintext fallback. |
| Client has a valid cert but cannot call a tool | Edge TLS identity, token claims/identity, OPA decision | Trace why authn succeeded but authz denied. |
| Token rejected despite a correct password/client secret | Issuer, audience, expiry, scope, JWKS, enrolled subject/SAN | Sanitized reason and trace ID, not a raw token. |
| Rotation job fails near expiry | Issuance role/ACL, CSR and SPKI, issuer availability, clocks, activation | Old/new public fingerprints and timing; fail closed rather than reuse an expired credential. |
| Direct Pod-IP path unexpectedly works | CNI enforcement and additive policies, selector ownership and namespace | Expected vs measured reachability; review any unauthorized path. |
| Gemini request fails | WIF metadata, IAM prediction permission, approved DNS/VIP/API model and quota | Preserve degraded outcome; no arbitrary fallback/provider switch. |
| Model suggests an unauthorized action | Pydantic output contract, scoped recommendation catalog, execution flag | Reject recommendation and keep deterministic authority unchanged. |
| Report says PASS but a new workload/revision appeared | Original report time/UID/hash, current inventory and snapshot | Re-assess drift; do not claim continuous proof from an old report. |

### The 60-second interview introduction

Adapt this to the work you have **actually performed**:

> I built a private MCP-based AI platform on GKE using two isolated simulated applications. I separated transport security, workload identity and deterministic tool authorization. The gateway uses mutual TLS, OpenBao issues short-lived certificates, Keycloak provides OAuth access tokens, and OPA evaluates explicit principal/tool/resource grants. I implemented real client key regeneration and tested expiration, revocation, isolation and failure recovery. I also built a read-only agentic intelligence layer with Vertex Gemini, Pydantic, CrewAI and LangGraph. The agents analyze verified evidence but cannot execute changes. Finally, I independently validated the deployment, captured trace and receipt evidence, and documented remaining risks and human acceptance.

If you have only executed local tests, say that you implemented and tested the mock workflow **and that live deployment is pending**. Never present optional EKS/Bedrock or continuous monitoring as implemented if you have not deployed and verified it.

### Suggested portfolio demonstration

Show the architecture, then demonstrate one positive and one negative operation. Correlate sanitized gateway request, policy decision and backend receipt identifiers. Show public SPKI evidence for rotation, the independent network/permission validation and the agentic report that cannot authorize execution. End with the final report, status, acceptance scope and one realistic production extension. Use your own words and be ready to explain the code without Claude Code.

## 9. Final SpeechOPS and instructor acceptance

The detailed rubric is [Gate12 SPEECHOPS](gate12/SPEECHOPS.md). Students receive 12–15 minutes for an oral and technical defense.

| Area | Points |
|---|---:|
| Architecture and trust boundaries | 15 |
| PKI and rotation | 15 |
| Access and network | 15 |
| End-to-end evidence | 20 |
| Agentic design | 15 |
| Assurance methodology | 15 |
| Business handoff | 5 |
| **Total** | **100** |

Target: at least 80/100 and **no critical security misconceptions**. An inability to distinguish mock from live, approval from execution, a hash from a signature, or an authorization failure from a pass blocks sign-off. The instructor reviews the actual Gate12 live report and residual risks; the student cannot self-attest or have an agent sign for the instructor.

Claude Code is a learning and engineering assistant. Follow each Gate's CLAUDE.md and CLAUDE_CODE.md. Ask it to explain code, identify possible false passes, propose test cases, and help reason through errors. Do not grant it uncontrolled cluster access, allow it to change policy or conceal failed tests, or send protected credentials/evidence. The student must be able to reproduce core reasoning and basic coding independently.

## 10. Jira tracking

The project foundation and twelve epics already organize the curriculum. Each gate's JIRA_STORIES.md contains its work packages and acceptance criteria.

| Epic | Scope |
|---|---|
| [KONG-55](https://theowaf.atlassian.net/browse/KONG-55) | Project 10 foundation |
| [KONG-56](https://theowaf.atlassian.net/browse/KONG-56) | Gate 01 — Environment Preparation |
| [KONG-57](https://theowaf.atlassian.net/browse/KONG-57) | Gate 02 — Private MCP Server Foundation |
| [KONG-58](https://theowaf.atlassian.net/browse/KONG-58) | Gate 03 — PKI Foundation |
| [KONG-59](https://theowaf.atlassian.net/browse/KONG-59) | Gate 04 — mTLS Gateway |
| [KONG-60](https://theowaf.atlassian.net/browse/KONG-60) | Gate 05 — Trusted Upstream Communication |
| [KONG-61](https://theowaf.atlassian.net/browse/KONG-61) | Gate 06 — OAuth and Identity Federation |
| [KONG-62](https://theowaf.atlassian.net/browse/KONG-62) | Gate 07 — Deterministic MCP Authorization |
| [KONG-63](https://theowaf.atlassian.net/browse/KONG-63) | Gate 08 — Ephemeral PKI and Key Rotation |
| [KONG-64](https://theowaf.atlassian.net/browse/KONG-64) | Gate 09 — Network Isolation and Hardening |
| [KONG-65](https://theowaf.atlassian.net/browse/KONG-65) | Gate 10 — Threat Modeling and Security Testing |
| [KONG-66](https://theowaf.atlassian.net/browse/KONG-66) | Gate 11 — Agentic Security Intelligence |
| [KONG-67](https://theowaf.atlassian.net/browse/KONG-67) | Gate 12 — Automated Security Assurance |

For each story: review acceptance criteria; execute the actual test; record outcome, scope, sanitized evidence and remediation owner if needed; obtain instructor review; then transition the issue. Share a reviewed summary rather than raw security logs. Jira state is not a substitute for test evidence.

## 11. Future extensions — keep the architecture growing

Choose a real business problem and propose a new control, owner, input/output contract, positive and negative test, recovery evidence and residual risk.

- Continuous telemetry ingestion from Cloud Logging, Pub/Sub, Falco and other approved security sources; managed evidence store and deduplication.
- Five-minute scheduled or queue-driven analysis with appropriate call budgets, backpressure, scaling and durable enterprise workflow checkpoints.
- Jira/Slack handoff through a separate human-approved integration with deduplication and least-privilege credentials.
- Production HA for gateway, OpenBao, Keycloak, OPA and stateful workflow storage; automated server/upstream certificate rotation and trust rollover.
- Admission controls for ownership of sensitive Pod labels and service accounts; inherited IAM, resource-level grants and egress/DNS review.
- Signed, retention-protected audit attestations; CI/CD assurance and supply-chain provenance.
- RAG document authorization, model adversarial testing, AI risk mappings and reviewed remediation.
- Separate EKS/Bedrock parity, using appropriate workload identity, private endpoints, explicit model selection and independently verified equivalent controls.

These are extensions, not claims that the present classroom implementation includes them.

## 12. Project Definition of Done

- [ ] All required live Gates 01–11 are independently validated, reviewed and linked.
- [ ] Gate12 mock exercise passes; fresh Gateway/Vertex capture stages and final live assessment pass.
- [ ] No critical unresolved required security check, failed or inconclusive acceptance item, or fabricated evidence.
- [ ] Credentials protected, time-bounded evidence verified, known residual risks documented, and optional AWS parity explicitly marked NOT_TESTED if omitted.
- [ ] Student explains architecture, trust boundaries, failure behavior and actual evidence in their own words.
- [ ] Instructor awards at least 80/100 SpeechOPS, finds no critical misconception and records independent bounded acceptance.
- [ ] Approved promotion/cleanup completed, costs reviewed and Jira stories updated based on actual evidence.

### Implementation status and limits

The supplied lab packages contain source code, walkthroughs, local validation and examples. At authoring, the Gate12 composite mock checks passed (20 Gate12 unit tests, 29 Gate10 fixture cases and 12 Gate11 unit tests with the actual local CrewAI/LangGraph workflow). These authoring results are **not a live GKE, real cloud inference, EKS or instructor acceptance result**. Students must execute the appropriate live tests on their own approved infrastructure. Earlier gate version and test limitations are documented in each LOCAL_VALIDATION.md.

The project is a bounded educational implementation. No claim is made of FedRAMP certification, continuous assurance, complete production IAM coverage, full end-to-end encryption of all simulation paths, high availability, autonomous SOAR or tested AWS parity.

**Success is not a cluster full of running Pods. Success is the student's ability to build, verify, defend and responsibly improve the architecture.**
