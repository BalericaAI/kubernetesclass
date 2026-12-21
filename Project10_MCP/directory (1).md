# Project 10 — Directory and File Guide

**Daneel Center of Cloud, AI & DevOps | Kubernetes / AI Platform Security Engineering**

**Primary implementation:** GKE + Vertex AI / Gemini  
**Optional future parity:** EKS + Bedrock / Claude (not live tested)

## 1. Why the repository is organized this way

Imagine that you have just joined a company as an AI Platform Engineer. Someone gives you a repository containing several hundred files and asks you to investigate why an MCP request failed.

Where do you begin?

You need to know which files describe the architecture, which implement the software, which configure Kubernetes, which enforce security decisions, and which demonstrate that the controls actually work.

Project 10 is organized into twelve **Gates**. Each Gate establishes a particular capability, tests it, and preserves evidence before moving forward. The source code, deployment configuration, test logic and evidence have different responsibilities.

Three questions should guide your reading:

1. **What is this file supposed to do?**
2. **Where does it run, and what authority does it have?**
3. **How can I demonstrate that it worked?**

Read [README.md](README.md) for the deployment sequence and prerequisites. Read [architecture.md](architecture.md) for the trust boundaries, namespace communication matrix and complete architecture. This guide explains how those ideas are implemented in the repository.

## 2. Project root

Extract the twelve Gate packages into the **same** project root. Validators in later Gates locate earlier source files, local configurations and live evidence using sibling paths.

```text
Project10_MCP_Security_Gateway/
├── README.md                         # Installation order and project objectives
├── architecture.md                   # Architecture, trust boundaries, network matrix
├── directory.md                      # You are here
├── project10_architecture_visuals.pdf # Three-page visual reference
├── gate01/                           # Environment preparation
├── gate02/                           # Private MCP foundation
├── gate03/                           # PKI foundation
├── gate04/                           # Private mTLS gateway
├── gate05/                           # Trusted upstream mTLS
├── gate06/                           # OAuth and identity federation
├── gate07/                           # Deterministic authorization
├── gate08/                           # Certificate rotation and key regeneration
├── gate09/                           # Network isolation and hardening
├── gate10/                           # Threat modeling and security testing
├── gate11/                           # Agentic security intelligence
└── gate12/                           # Independent security assurance
```

The downloadable Gate ZIP archives are packaging artifacts, not runtime components. After extraction, work in the appropriate Gate directory. Do not rename the Gate folders, nest one Gate inside another, or merge all scripts into a common folder.

For example, from `gate07/`, a reference to `../gate06/evidence/live.json` means the accepted Gate06 report in the sibling folder. That report is part of the promotion contract, not merely optional documentation.

### Reading order

| If you want to... | Start with |
|---|---|
| Understand the business problem and architecture | Root README, architecture and this directory guide |
| Deploy a Gate | That Gate's README, prerequisites and Definition of Done |
| Identify actual network permissions | Gate01 baseline and Gate09 matrix/rendering logic |
| Understand what an MCP tool is allowed to do | Gate02 contracts/dispatcher, Gate06 identity, Gate07 policy and PEP |
| Understand how private keys are created | Gate03 ceremony and Gate08 rotator |
| Understand how the AI agents coordinate | Gate11 `src/p10_intel/` |
| Prove the platform is functioning securely | Gate-specific validators and Gate12 |
| Prepare for an interview | Each Gate's SpeechOPS and the architecture interview questions |

## 3. Standard anatomy of a Gate

The following is a representative layout, **not** a claim that every Gate has every directory. Gate01 has a static Kubernetes baseline and Terraform example; many later Gates render manifests from validated inputs. Gate12 deliberately has no Kubernetes deployment folder.

```text
gateXX/
├── README.md
├── CLAUDE.md
├── CLAUDE_CODE.md
├── SPEECHOPS.md
├── JIRA_STORIES.md
├── LOCAL_VALIDATION.md
├── cleanup.md
├── requirements.txt
├── .gitignore                       # Where supplied
├── .claude/                         # Gates 01–09
│   └── settings.json
├── config/                          # Example or generated configuration contract
├── kubernetes/                      # Static objects or rendering guidance
├── policies/                        # Where applicable
├── scripts/                         # Operator tooling, probes, renderers, validators
├── src/                             # Packaged Python application, where applicable
├── tests/                           # Local fixtures and regression tests
├── evidence/                        # Locally generated assessment reports
└── examples/                        # Where supplied; sample outputs
```

### 3.1 Documentation files

| File | What it does |
|---|---|
| `README.md` | Authoritative Gate walkthrough: prerequisites, exact commands, deployment order, expected results, acceptance conditions. |
| `CLAUDE.md` | Project-specific instructions and security boundaries for Claude Code. It does not grant additional permissions. |
| `CLAUDE_CODE.md` | Guided questions and exercises for using Claude Code to understand, review and troubleshoot the implementation. |
| `SPEECHOPS.md` | Oral competency exercise: explain the design, controls, failure behavior and business value without relying on AI-generated answers. |
| `JIRA_STORIES.md` | Engineering work items, objectives and acceptance criteria; update Jira only after verifying the relevant work. |
| `LOCAL_VALIDATION.md` | Records the authoring-time local checks and their scope. Local test results are not proof of a live cloud deployment. |
| `cleanup.md` | Approved cleanup procedure. Retire temporary tests and enrollment without deleting resources or evidence that the next Gate needs. |

### 3.2 Source and dependency files

| File/folder | What it does |
|---|---|
| `requirements.txt` | Python dependency declarations for that Gate. Use a separate virtual environment for each Gate. |
| `requirements.lock` / `requirements.lock.txt` | Reviewed dependency lock inputs (Gate02 / Gate11 respectively). Follow the Gate's install instructions rather than combining all versions. |
| `Dockerfile` | Builds the specific runtime/probe image. Exists in Gate02 and Gate11; Gate01 has `probe/Dockerfile`. |
| `.dockerignore` | Excludes unnecessary/sensitive paths from the container build context where supplied (Gate02 and Gate11). Inspect the actual context before building. |
| `.gitignore` | Reduces accidental commits of generated files and local secrets; the supplied patterns differ by Gate. It is not a security control or guarantee. |
| `scripts/*_common.py` | Shared deterministic definitions, validation routines, predecessor reconstruction and manifest factories. |
| `scripts/*_contracts.py` | Typed data and trust contracts; reject invalid or unexpected inputs. Not every contract is a Pydantic model. |
| `scripts/render_gateXX.py` | Guarded, local rendering of environment-specific manifests after checking prerequisites. Rendering is not applying. |
| `scripts/*_probe.py` | A bounded test workload that exercises a particular behavior. Its output is an observation, not the final acceptance verdict. |
| `scripts/validate_gateXX.py` | Independent acceptance logic for the respective Gate. Read the documented phase and permissions; most inspect evidence/read cluster state, while Gate03 also exercises bounded synthetic PKI issuance. |
| `src/` | Reusable Python application packages: Gate02 MCP, Gate11 intelligence, Gate12 assurance. |
| `tests/` | Repeatable local unit, fixture and integration tests. Some exercise actual local TLS/SDK behavior; none alone establishes live GKE acceptance. |
| `.claude/settings.json` | Claude Code project settings included in Gates 01–09. These settings are not a substitute for RBAC, IAM, approval or human review. |

### 3.3 Configuration, manifests and results

| Folder | Purpose | Typical example |
|---|---|---|
| `config/` | Environment and run settings, example inputs, threat register; later Gates generate typed run configuration. | `gate01/config/gate01.example.json` |
| `kubernetes/` | Static baseline objects or documentation/templates for generated Kubernetes manifests. | `gate01/kubernetes/base/networkpolicies.yaml` |
| `policies/` | Deterministic security rules or PKI enrollment profiles. | `gate07/policies/authz.rego` |
| `terraform/` | Gate01 workload identity IAM example to integrate with existing Terraform. Not a second complete GKE stack. | `gate01/terraform/vertex-probe-iam.tf.example` |
| `evidence/` | Generated, linked reports from actual assessments; source packages may contain only a placeholder or explanation. | `gate09/evidence/live.json` (generated) |
| `examples/` | Mock outputs shipped for study, not valid live evidence. | `gate11/examples/mock-dashboard.html` |

**Important:** In later Gates, a `kubernetes/README.md` is intentionally not a set of static, ready-to-apply YAMLs. Renderer-generated JSON Kubernetes Lists are valid manifests. They bind approved images, public certificate data, configuration, predecessor evidence and precise network identities to the student's real environment. The README explains which generated group to apply and when.

## 4. Gate-by-Gate source map

Each table lists the implementation-specific files in that Gate. Paths are relative to the Gate directory. The common documentation and evidence conventions from Section 3 still apply.

### Gate01 — Environment Preparation

[Walkthrough](gate01/README.md)

This is the security foundation. Before deploying a single MCP Pod, the student establishes the namespace boundaries, resource controls, effective network isolation and inference-only identity.

| File / directory | Responsibility |
|---|---|
| `config/gate01.example.json` | Template for actual approved GKE, project, location, registry, model, network and probe settings. |
| `config/aws.optional.json` | Optional AWS configuration reference; not proof of EKS deployment. |
| `kubernetes/base/namespaces.yaml` | Nine Project 10 namespaces and baseline labels, including Pod Security labels. |
| `kubernetes/base/serviceaccounts.yaml` | Scoped Kubernetes service accounts; minimize API token use. |
| `kubernetes/base/networkpolicies.yaml` | Default-deny ingress/egress baseline for the project namespaces. |
| `kubernetes/base/resourcequotas.yaml` | Aggregate namespace resource limits. |
| `kubernetes/base/limitranges.yaml` | Container resource defaults and constraints. |
| `kubernetes/base/kustomization.yaml` | Groups baseline manifests for Kustomize. |
| `kubernetes/overlays/gcp/kustomization.yaml` | Active GCP overlay; `kubernetes/overlays/aws/README.md` documents the optional path. |
| `terraform/vertex-probe-iam.tf.example` | Example narrow Google IAM role/binding for the dedicated WIF principal. Integrate into the student's existing approved Terraform stack. |
| `probe/Dockerfile`, `probe/probe.py` | Container and bounded network/Vertex verification workloads; no credentials in probe output. |
| `scripts/gate01_common.py` | Configuration checks and manifest factories. |
| `scripts/validate_gate01.py` | Preflight, baseline and live checks; renders approved probe resources locally when requested. |
| `tests/test_gate01.py` | Configuration, rendering, validation and probe tests. |

**Engineering question:** Can I prove the network isolation works and the specific workload can access Vertex without using a static Google service-account key?

### Gate02 — Private MCP Server Foundation

[Walkthrough](gate02/README.md)

The business interface is introduced: a real MCP SDK server and two fictional application backends.

| File / directory | Responsibility |
|---|---|
| `Dockerfile` | Shared approved image for runtime modes and test Jobs. |
| `src/p10_mcp/__main__.py` | Runtime entry point with explicit modes, not arbitrary shell execution. |
| `src/p10_mcp/contracts.py` | Strict tool and data contracts. |
| `src/p10_mcp/server.py` | MCP protocol/server behavior and typed dispatch boundary. |
| `src/p10_mcp/dispatcher.py` | Allowlisted routing to a single fixed backend operation. |
| `src/p10_mcp/backend.py` | Falcon and Lindworm synthetic application behavior. |
| `src/p10_mcp/client.py` | Real MCP SDK client and independent connectivity checks. |
| `src/p10_mcp/audit.py` | Structured audit emission and correlation. |
| `src/p10_mcp/__init__.py` | Python package marker. |
| `scripts/gate02_common.py`, `scripts/render_gate02.py` | Narrow network exceptions, manifests and guarded rendering. |
| `scripts/validate_gate02.py` | Checks completed jobs, actual MCP behavior and correlated receipts. |
| `tests/test_gate02.py` | SDK/integration and manifest tests. |

**Engineering question:** What prevents an MCP tool invocation from becoming an arbitrary network request?

### Gate03 — PKI Foundation

[Walkthrough](gate03/README.md)

Before enabling mutual TLS, we need an independent way to establish and verify certificate trust.

| File / directory | Responsibility |
|---|---|
| `kubernetes/openbao.hcl` | OpenBao configuration. |
| `policies/gate04-client.json`, `policies/gate04-gateway.json` | Bounded certificate role/profile definitions. |
| `policies/gate04-client.hcl`, `policies/gate04-gateway.hcl` | OpenBao ACL policies governing enrollment operations. |
| `scripts/ceremony.py` | Offline root ceremony; only CSRs/public certs cross the offline boundary. |
| `scripts/bao_api.py` | Bounded, HTTPS-only OpenBao API helper; does not print credentials. |
| `scripts/configure_openbao.py` | Explicit authorized issuance/configuration phases. |
| `scripts/pki_contracts.py` | Deterministic certificate profile and trust validation. |
| `scripts/tls_proof.py` | Local mutual-TLS proof, separate from the actual NGINX gateway. |
| `scripts/gate03_common.py`, `scripts/render_gate03.py` | Private OpenBao storage, deployment/service and approved rendering. |
| `scripts/validate_gate03.py` | Actual bounded issuance, trust and TLS verification. |
| `tests/test_pki.py` | Certificate hierarchy and profile tests. |

**Engineering question:** Why must certificate signing authority and private key custody remain separate from the MCP application?

### Gate04 — Private mTLS Gateway

[Walkthrough](gate04/README.md)

Introduces NGINX, which authenticates the client certificate and terminates the edge TLS session.

| File | Responsibility |
|---|---|
| `kubernetes/nginx.conf.template` | Reviewed edge TLS, peer certificate validation and proxy configuration template. |
| `scripts/gateway_contracts.py` | Checks actual Gate03 leaf credentials and their intended identities. |
| `scripts/gate04_common.py`, `scripts/render_gate04.py` | Private gateway, scoped connectivity, public-only config and finite test Jobs. |
| `scripts/gateway_probe.py` | Actual MCP SDK and strict TLS tests, including invalid client cases. |
| `scripts/validate_gate04.py` | Independent gateway evidence verification without reading Secret values. |
| `tests/test_gate04.py` | Certificate contract and SDK integration tests. |

NGINX binds unprivileged port 8443 and the private Service maps 443 to it. At this stage the upstream hop has not yet gained the separate mTLS introduced in Gate05.

### Gate05 — Trusted Upstream Communication

[Walkthrough](gate05/README.md)

A second TLS connection ensures that a request reaching MCP really came from an enrolled gateway.

| File | Responsibility |
|---|---|
| `kubernetes/nginx.conf.template` | Gateway configuration with verified upstream TLS. |
| `scripts/issue_gate05.py` | Authorized CSR issuance for the separate transport identities. |
| `scripts/upstream_contracts.py` | Public peer/identity and credential-use contracts. |
| `scripts/trusted_mcp.py` | MCP's native TLS peer binding; cannot trust arbitrary forwarded HTTP identity headers. |
| `scripts/gate05_common.py`, `scripts/render_gate05.py` | Guarded transition to the separately authenticated upstream connection. |
| `scripts/upstream_probe.py` | Actual SDK, bypass/spoofing and peer TLS tests. |
| `scripts/validate_gate05.py` | Independent live verification of the upstream and negative cases. |
| `tests/test_gate05.py` | Trust and local transport integration tests. |

**Engineering question:** Why is an encrypted edge connection insufficient when the gateway forwards the request to another service?

### Gate06 — OAuth and Identity Federation

[Walkthrough](gate06/README.md)

Introduces a stable logical client identity through private Keycloak OAuth and matches that identity with certificate-based trust.

| File | Responsibility |
|---|---|
| `scripts/prepare_identity.py` | Generates the realm, scoped client configuration and permitted identity directory for the approved environment. |
| `scripts/issue_gate06.py` | Authorized certificate issuance for the updated transport path. |
| `scripts/oauth_contracts.py` | Deterministic token/claim and identity checks. |
| `scripts/oauth_mcp.py` | MCP peer and OAuth-aware boundary. |
| `scripts/oauth_probe.py` | Uses real client-credentials flows and MCP calls, including rejection tests. |
| `scripts/gate06_common.py`, `scripts/render_gate06.py` | Private HTTPS issuer, scoped connectivity and upgraded gateway/MCP manifests. |
| `scripts/validate_gate06.py` | Independently correlates valid and invalid token/identity behavior. |
| `tests/test_gate06.py` | JWT and OAuth identity fixtures. |
| `ENTRA_EXTENSION.md` | Future Microsoft Entra integration guidance; not the deployed Keycloak path. |

The generated `directory.json` describes allowed public identity mappings. `project10-realm.json` and `clients.json` contain private client material and must remain in the approved protected directory, not Git or student evidence.

### Gate07 — Deterministic MCP Authorization

[Walkthrough](gate07/README.md)

The heart of the deterministic governance boundary: OPA decides and MCP enforces. The model is not involved in permission decisions.

| File | Responsibility |
|---|---|
| `policies/grants.json` | Declared principal/tool/resource/action grants. |
| `policies/authz.rego` | Business operation authorization rule. |
| `policies/system_authz.rego` | OPA API authentication/authorization guard. Distinct from business tool grants. |
| `scripts/policy_contracts.py` | Strict typed policy inputs and validated decisions; no caller-supplied trusted principal. |
| `scripts/policy_mcp.py` | PEP: only a valid explicit allow can reach fixed backend dispatch. |
| `scripts/issue_gate07.py` | Operator CSR issuance, including scoped PDP transport identity. |
| `scripts/matrix_contract.py` | Independent expected permission test cases, not generated merely from policy output. |
| `scripts/generate_rego_tests.py` | Offline OPA test generation. |
| `scripts/policy_probe.py` | Real OAuth/mTLS/MCP authorization exercises. |
| `scripts/pdp_boundary_probe.py` | Tests OPA's authenticated API without dispatching tools. |
| `scripts/gate07_common.py`, `scripts/render_gate07.py` | Private PDP and guarded PEP/transport update. |
| `scripts/validate_gate07.py` | Independent matrix, evidence and failure/recovery verification. |
| `tests/test_gate07.py`, `tests/test_evidence.py`, `tests/test_sdk_policy.py` | Policy, evidence and SDK tests. |

A generated malformed-decision fixture is **fault-test-only**. Apply only during its documented isolated exercise and restore normal policy as instructed. Never apply the entire render directory indiscriminately.

### Gate08 — Certificate Rotation and Key Regeneration

[Walkthrough](gate08/README.md)

Two edge clients generate genuinely new private keys on the five-minute target with seven-minute leaf validity. Infrastructure certificate refresh is a separate procedure.

| File | Responsibility |
|---|---|
| `scripts/configure_rotation.py` | Authorized, independent CSR-only AppRole enrollment setup. |
| `scripts/split_oauth.py` | Outputs only each workload's own OAuth credential into protected storage. |
| `scripts/rotator.py` | Generates local keys, submits CSRs, checks signed leaves and atomically activates the pair. |
| `scripts/rotation_contracts.py` | Runtime PKI/rotation constraints and independent identity mapping. |
| `scripts/rotation_mcp.py` | MCP boundary with revocation and rotating-certificate identity handling. |
| `scripts/rotation_probe.py` | Finite rotation Jobs that prove real key generation and access behavior. |
| `scripts/exercise_faults.py` | **Operator-only** isolated revocation and bounded PKI fault/restoration exercise. |
| `scripts/retire_enrollment.py` | Retires temporary dedicated enrollment without destroying the shared CA. |
| `scripts/gate08_common.py`, `scripts/render_gate08.py` | Staged public configuration, scoped paths and rotation/recovery workloads. |
| `scripts/validate_gate08.py` | Independent timing, SPKI, expiry, revocation and recovery evidence. |
| `tests/test_rotation.py`, `tests/test_live_tls_fixture.py` | Rotation contracts and real local fixture TLS/SDK behavior, not live OpenBao/NGINX/OPA. |

**Engineering question:** Did the public key actually change, or was the old key simply re-certified? Why must recovery and revocation be tested separately?

### Gate09 — Network Isolation and Hardening

[Walkthrough](gate09/README.md)

Final intended namespace communication permissions: eleven allowed logical classes, seventy-nine denied; the test plan expands them into 320 TCP observations.

| File | Responsibility |
|---|---|
| `scripts/gate09_common.py` | Exact communication matrix, policy inventory and public-only predecessor reconstruction. |
| `scripts/render_gate09.py` | Two-phase renderer: hardening, then checks against actual Service/Pod addresses for probe generation. |
| `scripts/network_probe.py` | Bounded credential-free TCP observations to fixed targets. |
| `scripts/rate_probe.py` | Controlled gateway rate/size/normal-operation exercises using an enrolled short-lived identity. |
| `scripts/validate_gate09.py` | Independent network, rate, resource, effective RBAC/IAM and admission checks; no policy repair. |
| `tests/test_gate09.py` | Local manifest and evidence fixtures. |

This is where students should look when explaining why the inference-only role can contact the approved Google API path, but must not reach the MCP gateway.

### Gate10 — Threat Modeling and Security Testing

[Walkthrough](gate10/README.md)

The system is now mature enough for controlled regression testing and a formal threat model.

| File | Responsibility |
|---|---|
| `threat-model.md` | Human-readable trust boundaries, abuse cases, coverage and remaining risks. |
| `config/threats.json` | Machine-readable threat register for assessment and evidence correlation. |
| `scripts/gate10_common.py` | Verified Gate09 source reconstruction and bounded forward certificate refresh. |
| `scripts/render_gate10.py` | Renders approved refreshed transport and finite live probe Jobs, without adding new network permits. |
| `scripts/fixture_harness.py` | Exercises actual middleware/dispatcher logic locally for negative and positive fixture cases. |
| `scripts/live_probe.py` | Fixed-target live negative/recovery tests in the isolated lab. |
| `scripts/validate_gate10.py` | Independent fixture/live replay and correlation; never translates fixture PASS into live PASS. |
| `tests/test_gate10.py` | Local-only regression and evidence tests. |

Gate12's live window must be planned before the fresh Gate10 assessment. Preserve probe logs and Jobs until the required capture is complete.

### Gate11 — Agentic Security Intelligence

[Walkthrough](gate11/README.md)

Gate11 is the point where the student applies CrewAI, LangGraph, Pydantic and cloud inference to **existing validated evidence**. It does not add any authority to the request path.

```text
gate11/
├── Dockerfile
├── requirements.txt
├── requirements.lock.txt
├── config/
│   └── README.md
├── scripts/
│   ├── prepare_gate11.py
│   └── validate_gate11.py
├── src/
│   └── p10_intel/
│       ├── __init__.py
│       ├── contracts.py
│       ├── evidence.py
│       ├── catalog.py
│       ├── providers.py
│       ├── ledger.py
│       ├── workflow.py
│       ├── cli.py
│       ├── deployment.py
│       └── presentation.py
├── tests/
│   └── test_gate11.py
├── kubernetes/
├── evidence/
└── examples/
```

| File | Responsibility |
|---|---|
| `src/p10_intel/contracts.py` | Pydantic data types for sanitized evidence, inference choices and validated output. |
| `src/p10_intel/evidence.py` | Verifies source evidence and lineage, projects bounded numeric facts and separates historical from synthetic scope. |
| `src/p10_intel/catalog.py` | Closed vocabulary of approved recommendation codes and associated advisory content. Not executable tools. |
| `src/p10_intel/providers.py` | Explicit Vertex/Gemini and optional Bedrock/Claude provider interfaces; no silent fallback. |
| `src/p10_intel/ledger.py` | Durable per-role invocation accounting and fail-closed response to ambiguous interrupted calls. Not a guarantee of exactly-once billing. |
| `src/p10_intel/workflow.py` | CrewAI coordinates bounded specialist assignments; LangGraph owns durable staged workflow, checkpoints and human review. |
| `src/p10_intel/cli.py` | Command interface for starting, resuming and reviewing a run. |
| `src/p10_intel/deployment.py` | Builds scoped manifests from verified lineage, reusing the Vertex-only role and existing network permissions. |
| `src/p10_intel/presentation.py` | Offline HTML dashboard, static Prometheus metrics and human-reviewed handoff draft. No automatic ticket or chat dispatch. |
| `src/p10_intel/__init__.py` | Python package marker. |
| `scripts/prepare_gate11.py` | Generates a typed RunSpec, verifies prerequisites and optionally renders bounded Jobs/PVC for live deployment. |
| `scripts/validate_gate11.py` | Independent validation of mock and live workflow evidence. |
| `tests/test_gate11.py` | Actual local CrewAI/LangGraph orchestration with mock inference, fault handling and data contracts. |
| `examples/mock-dashboard.html`, `examples/mock-handoff.md`, `examples/mock-metrics.prom`, `examples/mock-validation.json` | Read-only examples of the report, dashboard, metrics and advisory handoff; all mock. |

The five specialist roles — Certificate Guardian, Gateway Telemetry Analyst, MCP Guardian, Risk & Compliance Analyst and Remediation Advisor — are coordinated in the existing workflow and recommendation catalog. There is not a separate Python file or permanent Kubernetes Deployment for each agent in this implementation.

**Engineering question:** Where would I add another specialist, which data contract must change, how would I constrain its invocation, and what tests would show that it cannot execute an MCP tool?

### Gate12 — Automated Security Assurance

[Walkthrough](gate12/README.md)

This is an independently operated capstone verifier, not another AI agent or Kubernetes Deployment.

| File | Responsibility |
|---|---|
| `scripts/validate_gate12.py` | Staged CLI for mock checks, session opening, fresh evidence captures, final reconciliation and separate instructor acceptance. |
| `src/p10_assurance/core.py` | Deterministic evidence contracts and report/session integrity checks. |
| `src/p10_assurance/live.py` | Read-only inventory observations and fixed Gate10/Gate11 validator invocation. |
| `src/p10_assurance/reporting.py` | Creates structured JSON/evidence, human-readable Markdown/HTML and JUnit XML outputs. |
| `src/p10_assurance/__init__.py` | Python package marker. |
| `tests/test_assurance.py` | Local-only assurance fixtures, including negative integrity and scope cases. |
| `config/README.md` | Session/configuration contract; consumes prior Gate settings without creating new cloud credentials. |
| `evidence/README.md` | Generated assessment structure, preservation and scope guidance. |
| `examples/gate12-final-mock.json`, `examples/gate12-final-mock.md`, `examples/gate12-final-mock.html`, `examples/gate12-final-mock.xml` | Example final machine-readable, human-readable, dashboard and test-report formats. |
| `examples/gate12-final-mock.json.sha256`, `examples/gate12-final-mock-artifacts/` | Mock integrity sidecar and supporting Gate10/Gate11 example reports. These cannot establish live acceptance. |

Gate12 itself uses Python 3.12's standard library. Gate10 and Gate11 validators still use their own environments. No model call is necessary to verify a model analysis result.

## 5. What changes during deployment?

A source package and a deployed environment are not the same thing. The source repository intentionally avoids real cloud credentials and short-lived material.

The diagram describes the usual relationship:

```mermaid
flowchart TD
    S["Reviewed source, policies and example configuration"] --> C["Actual local configuration"]
    C --> R["Guarded render / preflight"]
    P["Accepted predecessor evidence"] --> R
    R --> M["Generated, reviewed Kubernetes manifests"]
    M --> O["Authorized operator applies in documented order"]
    X["Private credentials outside Git"] -->|Scoped Secret creation| O
    O --> L["Live workloads and bounded probes"]
    T["Local tests / fixtures"] --> V["Independent validation"]
    L --> V
    V --> E["Scoped report + SHA-256 + review"]
    E --> N["Next Gate"]
```

The exact procedures differ by Gate. Gate03 performs operator-managed PKI ceremony steps; Gate11 builds typed run specifications and Jobs; Gate12 is an independent workstation program. Do not assume every Gate runs a renderer or deploys objects.

### Example of an on-disk Gate after execution

The following is illustrative, **not shipped evidence**:

```text
gate09/
├── config/
│   ├── gate09.example.json          # Reviewed template (source)
│   └── gate09.local.json            # Actual settings, generated/locally prepared
├── scripts/
├── tests/
├── rendered-hardening/              # Locally rendered manifest group
├── rendered-probes/                 # Locally rendered probe manifest group
├── .venv/                           # Local virtual environment
└── evidence/
    ├── live.json                    # Actual validator report, only after exercise
    └── live.json.sha256             # Integrity sidecar
```

Check the current Gate README for the actual output directory names and CLI flags. Do not copy the example paths above as a deploy command.

### Local configuration workflow

Gates 01–10 normally ship a `config/gateXX.example.json` template. Follow that Gate's preparation steps to populate `config/gateXX.local.json`; do not invent settings or use a copied prior student's values.

Gate11's `prepare_gate11.py` generates the typed mock/live run configuration. Do not edit an existing live run's evidence or provider binding. Gate12 consumes verified existing configurations and opens an assessment session; it does not create a new cloud configuration stack.

### Generated manifests

The `rendered/` and `rendered-*/` folders are generated locally, not authoritative source. The renderer generally produces numbered JSON List manifests for configuration, policy, workload and probe stages. Some contain deliberate fault fixtures or phase-specific Jobs.

Review each file before applying it, verify the active context, apply only the documented group and wait for required readiness. Do **not** run a recursive apply over all Gates.

## 6. Credentials and storage: what belongs where?

| Information | Correct location / treatment |
|---|---|
| Python source, Rego policy, reviewed manifests/templates, synthetic fixtures | Version-controlled project source after review |
| Environment-specific configuration and generated manifests | Local protected lab workspace; these can reveal internal topology and identifiers |
| Public CA/leaf certificates and fingerprint records | Approved public-material directory and protected evidence retention per Gate; public cert does not mean unrestricted publication |
| Offline CA keys, listener keys, role credentials, OAuth client secrets | Separate authorized protected custody outside Git, linked only through documented operator steps |
| Kubernetes runtime credentials | Precisely scoped Secrets/mounts created by authorized operators; never print Secret values or attach them to evidence |
| Newly generated rotating edge keys | Private workload memory-backed storage in Gate08; only CSR/public data sent to issuer |
| Real reports, snapshots, logs, SHA-256 sidecars | Protected evidence storage; redact and obtain approval before sharing externally |
| Gate11 workflow state | Private local state directory for mock or scoped PVC for live; SQLite checkpoint/ledger, not authoritative evidence store |
| Examples and synthetic outputs | Clearly labeled mock/test scope; never renamed to live evidence |

The repository's `.gitignore` files help, but their coverage is not uniform (Gate12 currently has no supplied `.gitignore`). Inspect untracked files and build contexts before pushing. The safe default is to exclude private keys, tokens, enrollment data, real Secret content, state/PVC exports, local configs and sensitive generated reports from Git. A private repository is not a substitute for proper credential custody.

Never pass raw private logs, cert keys, bearer tokens or application secrets into an LLM prompt, Claude Code conversation, Jira attachment or Slack message.

## 7. Evidence is a separate engineering artifact

Evidence is how a student demonstrates actual behavior rather than merely showing an implementation.

```text
gateXX/
├── config/gateXX.local.json       # Actual run settings
└── evidence/
    ├── live.json                  # Canonical observed live report
    └── live.json.sha256           # Hash of those exact bytes
```

### What the files mean

| Evidence | Meaning |
|---|---|
| Preflight or baseline report (e.g. Gate01) | Prerequisite or baseline observation only. |
| Fixture/mock report | Local or synthetic validation. A PASS is scoped to that test. |
| Live report | Actual observed behavior for that specific validated deployment/run; only a valid live PASS meets corresponding predecessor requirements. |
| SHA-256 sidecar | Detects changes to exact report bytes. This alone is not a digital signature, immutable audit log or proof of authorship. |
| Public certificate fingerprints | Evidence of credential identity and key changes without exposing private keys. |
| Gate11 dashboard, metrics, handoff | Read-only advisory outputs derived from validated evidence; not access authorization or an automated incident ticket. |
| Gate12 final JSON/MD/XML/HTML and separate human acceptance | Independent reconciliation of historical, mock and fresh observations, scoped outcome and reviewer decision. |

Gate11 emits separate `evidence/mock.json` and `evidence/live.json` records (with sidecars). The corresponding `mock-outputs/` and `live-outputs/` directories contain `dashboard.html`, `metrics.prom` and, when produced, `handoff.md`. Static metrics can be consumed by a separately reviewed textfile collector. Nothing here is a continuously running telemetry pipeline.

Gate12 opens a bounded assessment session, stores session metadata, captures fresh Gate10 and Gate11 reports before the relevant Jobs/logs/PVC disappear, reconciles those with earlier evidence, and writes a final report and separate human approval record. Keep all of these files in their documented locations and preserve exact bytes.

### Rules for progression

1. Run the correct validator for the actual Gate and phase.
2. Keep original config, report and SHA-256 sidecar.
3. Independently verify the report hash, check scope and inspect underlying observations.
4. Preserve rejection and failure evidence; do not manually change a FAIL to PASS.
5. Use a new report path for reruns and follow the Gate's approved canonical-evidence/promotion procedure.
6. Capture fresh Gate10/11 evidence in the Gate12 window before cleanup; never manufacture old Jobs or restore expired credentials to recreate a historical result.
7. Update Jira when the acceptance criteria and review are complete.

## 8. Troubleshooting — follow the symptom to the correct folder

| Symptom | First place to investigate |
|---|---|
| Wrong project or cluster; unexpected namespace policy | Gate01 `config/`, `kubernetes/base/`, preflight |
| MCP tool/schema or backend route issue | Gate02 `src/p10_mcp/` and the active Gate's MCP wrapper |
| CA chain, certificate purpose or issuer error | Gate03 `scripts/pki_contracts.py`, certificate ceremony/public evidence |
| Gateway TLS handshake error | Gate04 NGINX template and gateway probe; Gate05–08 for the promoted transport config |
| Gateway works but MCP rejects peer | Gate05 `trusted_mcp.py` and actual promoted upstream cert trust |
| Valid mTLS, but invalid JWT or mismatched client | Gate06 `oauth_contracts.py`, identity directory and current wrapper |
| Authenticated client receives a policy denial | Gate07 `policies/`, `policy_contracts.py`, `policy_mcp.py` and decision correlation |
| Certificate expires after rotation | Gate08 `rotator.py`, `rotation_probe.py`, independent key/CRL evidence |
| Untrusted Pod unexpectedly reaches a service | Gate09 exact matrix, CNI/effective policies, network probe and actual target readiness |
| Negative security regression fails | Gate10 threat register, fixture/live probe, validator and backend receipts |
| Model unavailable or output rejected | Gate11 `providers.py`, `contracts.py`, invocation ledger and workflow state |
| Final report missing or inconsistent | Gate12 session/evidence, core contracts, capture sequence and original sidecars |

Debugging does not mean disabling a security boundary. Inspect the **currently promoted** workload version, its effective configuration and evidence; later Gates may replace or wrap earlier components. A failed probe is an opportunity to find which layer is incorrect, not permission to broaden egress, skip authentication or change the expected verdict.

## 9. Local development and responsible expansion

Use Gate-specific virtual environments and documented dependency pins. This avoids incompatible Python or Pydantic/CrewAI constraints spilling into another Gate. For a local source review, from the relevant Gate, the general pattern is:

```bash
# Example only: use the Gate README for the actual locked requirements and commands.
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

Gate11 uses its reviewed `requirements.lock.txt` setup; Gate12 requires the separate Gate10/11 interpreters for live verification. Do not install all gates into a single global environment.

### Where would a new feature belong?

| Proposed extension | Design and source location to consider |
|---|---|
| New MCP business operation | Review Gate02 contracts/server/dispatcher, then update Gate07 grants and the active PEP, threat model and independent test oracle. Do not add a blanket wildcard grant. |
| New deterministic authorization rule | Gate07 `policies/` plus typed policy contract and independent positive/negative regression tests. Version a new promoted stage rather than editing accepted evidence. |
| New certificate health analysis | Gate11 catalog/contracts/workflow for analysis of approved facts; a live collector needs a separately scoped design. |
| Another AI specialist | Gate11 `src/p10_intel/` contract, catalog, workflow, invocation budget and evidence validation. Coordinate through CrewAI; LangGraph remains workflow state owner. |
| Continuous telemetry collection | New reviewed collector component with explicit data contract, identity, routing/storage and threat model; not broader permissions for the existing inference Job. |
| Jira/Slack/Datadog integration | Dedicated adapter/notification boundary with reviewed egress, scopes, redaction, deduplication and human approval. Current handoff is a draft. |
| EKS/Bedrock | Explicit optional provider and reviewed new infrastructure parity implementation, CNI/network policy and IAM tests. Do not treat the existing provider adapter as proof of deployment. |

These are extension proposals, not additional shipped folders or implemented integrations. Before changing a source file, identify which later Gate reconstructs or validates it. Changes may invalidate predecessor hashes, expected manifests or acceptance contracts; preserve accepted versions and create a reviewed new run.

## 10. SpeechOPS — navigate the repository without AI assistance

Ask the student to open the repository, locate the actual relevant file, and explain the answer.

1. Where are the nine namespaces and default-deny policies defined?
2. Which files implement MCP tool definitions, typed arguments and fixed routing?
3. Where are certificate authority roles, policies and the offline ceremony separated?
4. Which file configures NGINX? Where does MCP validate its authenticated gateway peer?
5. Where is OAuth identity validated, and where is operation authorization decided?
6. Which file actually generates a fresh key? Which validator proves it changed?
7. Where is the independent network communication matrix? How would you prove a forbidden connection is blocked?
8. Which files own typed evidence, specialist coordination, workflow state and inference in Gate11?
9. What is the distinction between a mock report and a live report? How are they linked and protected?
10. Why does Gate12 run on the reviewer workstation instead of receiving another privileged service account?
11. If you introduce a new tool, which policy, tests, threat register and evidence must change?
12. Which generated files must never be committed or sent to a model?

**Interview standard:** a good answer names the file, explains why it exists, identifies its security boundary and describes a concrete way to verify behavior.

---

**Scope note:** This directory guide is derived from the actual extracted source directories for all twelve Gates. Local caches, ZIP packaging artifacts and environment-generated files are not part of the shipped source map. Examples of future extensions and generated outputs are clearly labeled. Use the Gate READMEs and implementation as the deployment authority; this document does not deploy a new resource, perform a fresh live assessment or change the existing security design.
