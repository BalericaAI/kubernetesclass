# Project 9 — Directory and File Organization
## Two Kingdoms, One Law

**Daneel Center of Cloud, AI & DevOps — Kubernetes Security Engineering**

| Attribute | Value |
|---|---|
| Document | `directory.md` |
| Revision | 1.0 — proposed engineering layout |
| Architecture baseline | [architecture.md](architecture.md) |
| Jira | [KONG-1 — Architecture Freeze and Project Foundation](https://theowaf.atlassian.net/browse/KONG-1) |
| Project root | `Project9_OPA_Runtime/` |
| Status | Structure specification; most listed files are planned, not implemented |

## 1. Why organize the project this way?

A company does not want an engineer to deploy a hundred YAML files and then say, "It works." It wants to know what each file does, which part of the system owns it, how to verify it, and how to recover when it fails.

Project 9 separates five kinds of work:

- **Gate instructions:** what the student must do and in what order.
- **Implementation:** the actual Python, Rego, Kubernetes and Kong configuration.
- **Contracts:** agreed names, schemas, routes, interfaces and dependency versions.
- **Verification:** repeatable checks independent of the application logic.
- **Evidence and SpeechOPS:** proof of behavior and the student's ability to explain it.

The most important rule: **one authoritative implementation for each component.** Gates introduce or extend that implementation. Do not copy an entire deployment into every Gate folder and allow those copies to diverge.

A Gate is an engineering milestone. A namespace is a Kubernetes isolation boundary. A directory is a source-code organization boundary. They are related but not interchangeable.

## 2. Project root — target layout

This is the intended repository structure once all twelve Gates have been developed. The following entries are **planned filenames**, except for this document and the architecture baseline. We will create files progressively. Do not create empty executable placeholders and pretend they are finished controls.

```text
Project9_OPA_Runtime/
├── architecture.md
├── directory.md
├── README.md
├── threat-model.md
├── .gitignore
├── requirements/
│   ├── README.md
│   ├── versions.yaml
│   ├── routes.json
│   ├── identity-contract.md
│   ├── event-contract.md
│   ├── lab-config.example.yaml
│   └── requirements-dev.txt
│
├── gates/
│   ├── README.md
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
│
├── apps/
│   ├── kingdoms/
│   ├── pep/
│   └── security_intelligence/
│
├── policies/
│   ├── README.md
│   ├── rego/
│   ├── data/
│   └── release/
│
├── manifests/
│   ├── README.md
│   ├── namespaces/
│   ├── kingdoms/
│   ├── kong/
│   ├── opa/
│   ├── pep/
│   ├── gatekeeper/
│   ├── networkpolicies/
│   ├── observability/
│   └── testing/
│
├── tests/
│   ├── README.md
│   ├── fixtures/
│   ├── unit/
│   ├── policy/
│   ├── integration/
│   ├── network/
│   ├── resilience/
│   ├── load/
│   └── assurance/
│
├── evidence/
│   └── README.md
│
└── speechops/
    ├── README.md
    ├── rubric.md
    └── final-defense.md
```

The root is the working directory assumed by the walkthroughs unless a command explicitly says otherwise. Root documents explain the entire project; Gate documents explain an individual milestone.

The architecture baseline lists two initial application directories. This detailed layout adds `apps/security_intelligence/` for Gate 11 rather than mixing monitoring code into the PEP. This is a proposed refinement, not a new mandatory AI dependency.

## 3. Root documentation

| File | Responsibility |
|---|---|
| `architecture.md` | Business problem, design, trust boundaries, decision flows and technical contracts. |
| `directory.md` | File ownership, logical dependencies, placement rules and conventions. |
| `README.md` | Student introduction, prerequisites, safe lab setup, Gate sequence and navigation. |
| `threat-model.md` | Assets, threats, trust boundaries, residual risks, controls and validation references. |
| `.gitignore` | Prevent accidental commits of secrets, machine-local configuration and generated outputs. |

Read architecture first, then directory and README. Implementation files must agree with those documents or a reviewed contract change.

## 4. The requirements directory

```text
requirements/
├── README.md
├── versions.yaml
├── routes.json
├── identity-contract.md
├── event-contract.md
├── lab-config.example.yaml
└── requirements-dev.txt
```

The word "requirements" means **the agreements the system must honor**, not merely Python packages.

| File | Function |
|---|---|
| `versions.yaml` | Approved dependencies and container image tags/digests, including Kubernetes compatibility, Kong mode, OPA/Rego, Python and test tools. |
| `routes.json` | Reviewed method/path-to-resource/operation/destination mapping. No client-supplied upstream URL. |
| `identity-contract.md` | Canonical consumer usernames, identity propagation trust assumptions, role scopes and credential handling. |
| `event-contract.md` | Trace ID, UTC timestamps, event types, decision and execution distinction, redaction and policy revision. |
| `lab-config.example.yaml` | Non-secret template for expected cluster context, project, registry, ingress configuration and discovered Kong/DNS settings. |
| `requirements-dev.txt` | Pinned local test and development dependencies. Runtime dependencies belong to the application that imports them. |

The route contract is authoritative. The PEP must load or implement a validated, reviewed mirror of it, and tests must detect drift. The external method/path contract is not a free-form proxy configuration.

Use a local ignored copy, `requirements/lab-config.local.yaml`, for each student. Do not put credentials into this file. The approved Kubernetes context and intended lab identifier must be explicitly checked by any script that can modify resources.

Versions are frozen during the foundation review; do not use arbitrary `latest` image tags or silently alter a dependency during a Gate. Document changes in Git and rerun the relevant tests.

## 5. Gates: the student workflow

Every Gate directory follows one teaching template:

```text
gates/gateNN-name/
├── README.md          # objectives, prerequisites, steps and expected outcomes
├── validate.py        # Gate-specific validation entry point, where appropriate
├── SPEECHOPS.md       # explain, draw, troubleshoot and state business value
└── cleanup.md         # owned resources, restoration or handoff
```

These are standard deliverables, not files that exist yet. A Gate README can invoke the reusable test suites or approved CLI tools; a wrapper should not duplicate validation logic. Any validation that is unsafe or disruptive is separated from the normal checks and requires an explicit lab-only opt-in.

| Gate | Directory | Jira Epic | Primary implementation ownership |
|---|---|---|---|
| 00 | Root documentation and `requirements/` | [KONG-1](https://theowaf.atlassian.net/browse/KONG-1) | Architecture, contracts, versions, threat model |
| 01 | `gate01-environment/` | [KONG-2](https://theowaf.atlassian.net/browse/KONG-2) | Preflight checks; namespace preparation |
| 02 | `gate02-backends/` | [KONG-3](https://theowaf.atlassian.net/browse/KONG-3) | `apps/kingdoms/`, `manifests/kingdoms/` |
| 03 | `gate03-kong-authentication/` | [KONG-4](https://theowaf.atlassian.net/browse/KONG-4) | `manifests/kong/`: isolated initial routes and consumers |
| 04 | `gate04-opa-runtime/` | [KONG-5](https://theowaf.atlassian.net/browse/KONG-5) | `manifests/opa/`, initial default-deny policy |
| 05 | `gate05-rego/` | [KONG-6](https://theowaf.atlassian.net/browse/KONG-6) | `policies/rego/`, baseline policy tests |
| 06 | `gate06-iam-data/` | [KONG-7](https://theowaf.atlassian.net/browse/KONG-7) | `policies/data/`, IAM validation, Chopper identity |
| 07 | `gate07-pep/` | [KONG-8](https://theowaf.atlassian.net/browse/KONG-8) | `apps/pep/`, strict schemas and test adapters |
| 08 | `gate08-distributed-authz/` | [KONG-9](https://theowaf.atlassian.net/browse/KONG-9) | Actual policy/backend HTTP clients and deployment |
| 09 | `gate09-gateway-integration/` | [KONG-10](https://theowaf.atlassian.net/browse/KONG-10) | `manifests/kong/target/`, remove direct routes |
| 10 | `gate10-network-isolation/` | [KONG-11](https://theowaf.atlassian.net/browse/KONG-11) | `manifests/networkpolicies/`, `tests/network/` |
| 11 | `gate11-security-intelligence/` | [KONG-12](https://theowaf.atlassian.net/browse/KONG-12) | `apps/security_intelligence/`, observer RBAC and storage |
| 12 | `gate12-assurance/` | [KONG-13](https://theowaf.atlassian.net/browse/KONG-13) | `tests/assurance/`, final checker and SpeechOPS |

Gate 00 is the foundation milestone, not an additional deployment Gate. It does not receive a separate numbered subdirectory.

### Required content of a Gate README

1. Business problem and what is being built.
2. Prior Gate requirements and expected cluster state.
3. Exact paths and working directory.
4. Explicit installation/change order and commands.
5. Positive and negative tests, expected result and actual evidence location.
6. Troubleshooting and recovery.
7. Exit criteria and SpeechOPS.
8. Cleanup or handoff to the next Gate.

**Do not advance just because a pod says Running.** Pass the applicable checks and demonstrate the boundary works.

## 6. Application directories

Each deployable Python application has its own dependencies, Dockerfile and entry point. Use a simple package layout suitable for students. Keep runtime code separate from tests and Kubernetes YAML.

### 6.1 Falcon and Lindworm — one implementation, two deployments

```text
apps/kingdoms/
├── README.md
├── Dockerfile
├── .dockerignore
├── requirements.txt
└── kingdoms/
    ├── __init__.py
    ├── main.py
    ├── config.py
    ├── schemas.py
    ├── operations.py
    └── telemetry.py
```

- `main.py`: FastAPI routes and health/readiness behavior.
- `config.py`: validated deployment-specific identity (Falcon or Lindworm) and configuration.
- `schemas.py`: typed API requests and simulated-operation receipts.
- `operations.py`: controlled read/status/write/restart/delete simulation. No real destructive actions and no shell passthrough.
- `telemetry.py`: sanitized receipts and request events; the backend can demonstrate whether dispatch occurred.

Falcon and Lindworm use the same image with different deployment configuration. They do not need two copies of the Python application. Use backend service names `falcon-service` and `lindworm-service`, ports 12000 and 3653 respectively.

### 6.2 Policy Enforcement Point (PEP)

```text
apps/pep/
├── README.md
├── Dockerfile
├── .dockerignore
├── requirements.txt
└── pep/
    ├── __init__.py
    ├── main.py
    ├── config.py
    ├── schemas.py
    ├── identity.py
    ├── routing.py
    ├── policy_client.py
    ├── backend_client.py
    ├── enforcement.py
    └── telemetry.py
```

| File | Engineering responsibility |
|---|---|
| `main.py` | FastAPI interface, error mapping and dependency wiring. |
| `config.py` | Approved service destinations, timeout limits and expected runtime settings. |
| `schemas.py` | Strict Pydantic v2 input/response contracts. Reject unknown fields and invalid values. |
| `identity.py` | Extract and validate authoritative Kong identity at the protected boundary. |
| `routing.py` | Match method and canonical route to fixed resource, operation and destination. |
| `policy_client.py` | Bounded HTTP call to OPA decision endpoint; require explicit Boolean result. |
| `backend_client.py` | Invoke only the allowlisted backend and operation, without automatic mutation retries. |
| `enforcement.py` | Orchestration: validate → decide → allow only on explicit true → dispatch → record outcome. |
| `telemetry.py` | Trace-linked decision and execution events; no credentials or arbitrary payloads. |

Keep test doubles in `tests/`; dependency injection makes unit tests possible but must not expose a production mock or fallback-allow switch. Neither the policy client nor a language model has authority to execute independently. Never pass a user-controlled host, URL, role, or downstream method through unchanged.

Deployment name: `policy-enforcement-point`. Service name: `pep-service`. Namespace: `ops`. Service port: 8080.

### 6.3 Security intelligence

```text
apps/security_intelligence/
├── README.md
├── Dockerfile
├── .dockerignore
├── requirements.txt
└── security_intelligence/
    ├── __init__.py
    ├── main.py
    ├── config.py
    ├── schemas.py
    ├── collector.py
    ├── correlator.py
    ├── rules.py
    ├── evidence_store.py
    ├── reporter.py
    └── advisory/           # optional extension, not required by the core
        ├── README.md
        └── analyst.py
```

The observer must not sit in the authorization request path. `schemas.py` validates normalized events; `collector.py` retrieves only permitted telemetry; `rules.py` and `correlator.py` produce deterministic findings; `evidence_store.py` manages single-writer SQLite persistence; `reporter.py` prepares sanitized findings/evidence for review.

The optional advisory module may summarize or recommend investigation, using a separately approved model dependency if desired. LangGraph is optional, not imported by the mandatory runtime unless deliberately enabled. The core must start and pass its tests without an AI API key. Do not give the advisory module a policy write, Kubernetes mutation, or execution tool. The synthetic Chopper probe belongs to `tests/network/` and `manifests/testing/`, not to the intelligence runtime.

The proposed namespace is `security-observability`. Confirm the name during foundation sign-off; use dedicated service accounts and RBAC appropriate to each workload. A PVC and a single writer are required for the Gate 11 SQLite exercise. Scaling collectors later does not imply scaling concurrent SQLite writers.

## 7. OPA and policy files

```text
policies/
├── README.md
├── rego/
│   ├── authz.rego
│   └── api_authz.rego
├── data/
│   ├── iam.json
│   ├── resources.json
│   └── validate_iam.py
└── release/
    ├── README.md
    └── release_policy.py
```

| File | Responsibility |
|---|---|
| `authz.rego` | Runtime business authorization; default deny, package and decision contract consistent with `kingdoms.authz.allow`. |
| `api_authz.rego` | Protect OPA's own API access; restrict policy/data modification through approved identity and server configuration. |
| `iam.json` | Trusted synthetic consumer-to-role assignments. Introduce Chopper here at Gate 06. No passwords or API key material. |
| `resources.json` | Trusted resource and action definitions; scopes and permitted operations as reviewed policy data. |
| `validate_iam.py` | Strict Pydantic validation of policy data before release. Reject unknown or invalid values and incompatible references. |
| `release_policy.py` | Planned controlled build/release helper: validate policy and data, run tests, generate revision metadata and produce one approved deployable policy artifact. |

OPA tests belong in `tests/policy/`. Keep the policy business decision distinct from authorization for the OPA server's management endpoints. The precise data document schema and packaging method will be finalized in Gates 04–06. JSON files must be packaged into the agreed OPA document paths; do not infer logical data keys solely from their filenames.

The deployment consumes the reviewed release rather than editing policy inside running pods. Verify the decision and revision across replicas. Do not permit the PEP to write policy/data. Store generated release artifacts outside the tracked source tree or in a designated ignored build location.

**Policy change sequence:** validate data → run Rego tests → review policy/data together → build versioned artifact → deploy under approved procedure → verify active revision and behavior → record evidence. If verification fails, stop and restore a reviewed compatible revision.

Canonical OPA namespace: `policy-system`. Deployment: `opa-runtime`. Service: `opa-runtime-service`, port 8181. Decision: `POST /v1/data/kingdoms/authz/allow`.

## 8. Kubernetes manifests and staged delivery

```text
manifests/
├── README.md
├── namespaces/
│   ├── falcon.yaml
│   ├── lindworm.yaml
│   ├── policy-system.yaml
│   ├── ops.yaml
│   ├── security-testing.yaml
│   └── security-observability.yaml
├── kingdoms/
│   ├── falcon-sa.yaml
│   ├── falcon-deployment.yaml
│   ├── falcon-service.yaml
│   ├── lindworm-sa.yaml
│   ├── lindworm-deployment.yaml
│   └── lindworm-service.yaml
├── kong/
│   ├── README.md
│   ├── consumers.yaml
│   ├── key-auth.yaml
│   ├── credentials.example.md
│   ├── stage03-isolated/
│   │   └── direct-backend-routes.yaml
│   └── target/
│       ├── trusted-identity.yaml
│       └── pep-routes.yaml
├── opa/
│   ├── opa-sa.yaml
│   ├── opa-config.yaml
│   ├── opa-deployment.yaml
│   └── opa-runtime-service.yaml
├── pep/
│   ├── pep-sa.yaml
│   ├── pep-config.yaml
│   ├── pep-deployment.yaml
│   └── pep-service.yaml
├── gatekeeper/
│   ├── README.md
│   ├── templates/
│   └── constraints/
├── networkpolicies/
│   ├── README.md
│   ├── default-deny.yaml
│   ├── allow-kong-to-pep.yaml
│   ├── allow-pep-to-opa.yaml
│   ├── allow-pep-to-falcon.yaml
│   ├── allow-pep-to-lindworm.yaml
│   ├── allow-required-dns.yaml
│   └── allow-observability-required.yaml
├── observability/
│   ├── observer-sa.yaml
│   ├── observer-rbac.yaml
│   ├── evidence-pvc.yaml
│   ├── intelligence-config.yaml
│   └── intelligence-deployment.yaml
└── testing/
    ├── README.md
    ├── chopper-probe-sa.yaml
    └── chopper-probe-job.yaml
```

These are proposed manifest groupings; individual filenames, precise Kong resources and policy distribution mechanics may be refined during implementation. Discover the existing Kong namespace and configuration method in Gate 01. Do not mix incompatible Kong configuration mechanisms or reinstall Gatekeeper over a working Project 8 installation. For NetworkPolicy files containing several resources, each resource still needs an explicit correct namespace, selector and direction. Gatekeeper inherits applicable Project 8 constraints and only adds agreed project-specific ones.

### Stable object naming

| Namespace | Deployment | Service | Port |
|---|---|---|---|
| falcon | falcon | falcon-service | 12000 |
| lindworm | lindworm | lindworm-service | 3653 |
| policy-system | opa-runtime | opa-runtime-service | 8181 |
| ops | policy-enforcement-point | pep-service | 8080 |
| security-testing | Temporary probe Job | None | N/A |
| security-observability | Intelligence workload (name to finalize) | None required | N/A |

All four protected services are ClusterIP. The only approved external ingress is the existing Kong proxy, over HTTPS. Internal TLS/workload authentication requirements must be honored according to environment trust level.

### Gates 03 and 09: an explicit transition, not two concurrent architectures

The intermediate direct-backend routes are used for an isolated authentication-only exercise in Gate 03. They must be **removed** at the Gate 09 cutover. The two Kong route directories are mutually exclusive teaching stages. Applying the target directory does not necessarily delete other existing route objects. Gate 09 must inventory and explicitly remove only owned obsolete routes, then verify no alternative paths remain. Gate 10 completes the network isolation and bypass testing.

Never recursively apply the entire `manifests/` tree. Doing so could deploy mutually exclusive routes, isolation rules ahead of required allow rules, unreviewed constraints, future workloads or test Jobs. Each Gate README will identify the exact files and install order, the namespace, the expected existing state and how to observe readiness. Preflight and review any diff before applying changes. Temporary insecure configurations stay isolated and are not exposed to the public Internet.

### Apply conventions

- One source location per deployable Kubernetes object; no repeated deployed copies in Gate folders.
- Always confirm the expected cluster context and namespace before writes.
- Prefer explicit paths in commands; avoid blanket apply/delete across the project.
- Use service accounts dedicated to individual workloads; disable token mounting when unnecessary.
- Keep image, policy and ConfigMap revision changes controlled and verifiable.
- Build NetworkPolicy rules around actual approved workload and namespace selectors; correct ingress/egress must both be demonstrated.
- OPA admin API protection is application-layer authorization, not a consequence of allowing just TCP 8181.
- Restore temporary test access or test changes before advancing.

## 9. Verification and test ownership

```text
tests/
├── README.md
├── fixtures/
│   ├── authz-baseline-30.json
│   ├── authz-expanded-40.json
│   ├── network-matrix-20.json
│   ├── example-events.jsonl
│   └── test_doubles.py
├── unit/
│   ├── test_kingdoms.py
│   ├── test_pep_schemas.py
│   ├── test_pep_routing.py
│   ├── test_pep_enforcement.py
│   ├── test_iam_validation.py
│   └── test_correlation.py
├── policy/
│   ├── authz_test.rego
│   └── api_authz_test.rego
├── integration/
│   ├── test_kong_identity.py
│   ├── test_opa_decision.py
│   ├── test_backend_receipts.py
│   ├── test_distributed_authz.py
│   └── test_gateway_end_to_end.py
├── network/
│   ├── README.md
│   └── chopper_probe.py
├── resilience/
│   ├── test_pdp_failure.py
│   ├── test_revision_drift.py
│   └── test_restoration.py
├── load/
│   └── authorization.js
└── assurance/
    ├── README.md
    ├── all_gates_checker.py
    ├── checks/
    ├── schemas.py
    └── reporting.py
```

Unit tests use local test doubles; distributed tests must interrogate the real approved gateway, PEP, OPA and backend services. Fixtures describe expected results independently of the implementation. Deriving all expected decisions from the same Rego rules being tested would make a broken policy appear correct.

| Suite | Gate milestone | Proof required |
|---|---|---|
| Baseline 30 | 05 | 12 allows, 18 denies |
| Expanded 40 | 06; end-to-end repeat at 09 | 18 allows, 22 denies |
| Network matrix 20 | 10 | 4 approved edges, 16 denied alternatives |
| Correlation | 11 | Correct findings, linked evidence, no secret leakage |
| Final assurance | 12 | All mandatory security invariants pass; actual test counts documented |

The counts are expected design fixtures, not evidence of completed test runs. Additional malformed-input, unknown-identity, OPA API security, DNS, failure and recovery tests sit outside these matrices. Test absence, missing privileges or missing evidence is inconclusive, not a pass.

The proposed master checker is named `tests/assurance/all_gates_checker.py`. Gate-specific checkers delegate to reusable checks. Never build a checker which only confirms Kubernetes objects exist, or reports PASS for a skipped mandatory test. The program should operate in an explicit lab context, report PASS/FAIL/INCONCLUSIVE, produce structured reports, and return nonzero for incomplete or unsafe mandatory results. Disruptive tests require explicit opt-in and restoration with verification.

## 10. Evidence and logs

```text
evidence/
├── README.md
└── <run_id>/                      # generated, not committed
    ├── run-metadata.json
    ├── gate-results.json
    ├── gate-report.md
    ├── junit.xml
    ├── sanitized-events.jsonl
    └── sha256-manifest.txt
```

Example run identifier: `gate10-lab07-20261218T190000Z`. Use a unique identifier and avoid personally identifying data unless required by the approved submission process.

`run-metadata.json` records lab identity, revision, timestamp, policy revision, tool versions, scope and Gate. Every check records a stable identifier, expected and observed result, outcome and relevant sanitized evidence. A trace ID links one request's path across Kong, PEP, OPA and the backend where available.

The Gate 11 evidence PVC is runtime state, not the repository directory. Export sanitized reports to the local evidence directory; preserve the durable instructor-approved copy according to the class retention policy. Generate SHA-256 digests for reviewed exports and protect the reference digest separately; hashing alone does not authenticate authorship.

Never store Secret contents, API keys, tokens, private keys, raw logs containing sensitive data, or unredacted payloads in evidence. Limit access to reports and separate raw telemetry storage from approved submission artifacts. Do not publish raw evidence automatically to Jira or a public repository.

## 11. Git and secret hygiene

Track documentation, reviewed source, safe example/fixture data, manifests without credentials, tests and lock/version files. Keep generated evidence/run output, local configuration, private keys and credentials out of Git.

Proposed root `.gitignore` starting policy (review as the implementation evolves):

```gitignore
# Local Python and test environment
.venv/
__pycache__/
*.py[cod]
.pytest_cache/
.coverage
htmlcov/

# Local deployment settings and credentials
.env
.env.*
!.env.example
requirements/lab-config.local.yaml
secrets/
*.key
*.pem
*.p12
*.pfx
*.kubeconfig
credentials.local.*
**/*-secret.local.yaml

# Generated, potentially sensitive outputs
evidence/*
!evidence/README.md
*.sqlite
*.sqlite3
*.sqlite-wal
*.sqlite-shm
build/
dist/
policies/release/generated/
```

This is an example of defense in depth, not a complete secret detection system. Do not put an actual private key under a tracked filename simply because it is absent from these patterns. Exclude credentials from Docker build context with application-specific `.dockerignore` files when the Dockerfiles are generated. Review staged files and scan for secrets before committing. If a key leaks, revoke/rotate it and follow the incident response procedure; deleting it from a later commit is insufficient.

Use the approved cluster secret creation process and scoped credential management in Gate 03. Store only examples and references in the repository. Treat cloned code, reports and AI-generated suggestions as untrusted until reviewed.

## 12. SpeechOPS organization

```text
speechops/
├── README.md
├── rubric.md
└── final-defense.md
```

Each Gate has its own `SPEECHOPS.md` containing questions and a short practical demonstration. Shared rubrics and the final defense live in the central folder so scoring remains consistent.

Students must demonstrate:

1. What the component does in normal language.
2. Where it sits in the traffic or operational flow.
3. What it does when a request is not allowed or a dependency fails.
4. What evidence demonstrates the behavior.
5. What business risk or operational problem the implementation addresses.

Example Gate 07 prompt: "You receive a valid API credential, but the requested operation is not permitted. Walk me through the authentication result, Pydantic validation, OPA decision, PEP response and evidence that Falcon or Lindworm did not execute the request."

Target final defense: 80/100 with no critical security misconception, human-reviewed using the architecture rubric. A student should be able to show their actual code and logs without reading an AI-generated answer.

## 13. File naming and handoff rules

- Gate directories: `gateNN-short-name`, zero-padded and stable.
- Python packages and modules: lowercase `snake_case`; Kubernetes resource names: DNS-compatible lowercase hyphenated names.
- Manifest filenames: component plus resource type, e.g. `opa-runtime-service.yaml`.
- Keep the same canonical resource, principal and operation identifiers across Rego, Python, routes, manifests, tests and evidence. Identity IDs remain `chewbacca`, `darth-malgus`, `hk-47` and `chopper`.
- Document new components in the relevant folder README; update the architecture contract for a reviewed interface or security-boundary change.
- Record versioned changes in Git, identify the Jira Epic and evidence run, and rerun relevant regressions. Do not mark a Gate complete until mandatory checks and SpeechOPS have passed.

### A safe way to begin

From the intended parent directory of the class repo, create `Project9_OPA_Runtime/` only if it does not exist already. Put the reviewed root documents in it. Add the first Gate folder when the foundation is signed off, then create application and manifest folders as their Gates introduce them. Avoid empty placeholder scripts that appear deployable. A future Git checkout might omit empty directories; that is expected.

The target layout is the map of what we intend to build. The repository at an early Gate will legitimately contain only a subset.

### Foundation exit checklist

- [ ] Architecture and directory contracts reviewed together.
- [ ] Existing Project 8 components identified without changing shared infrastructure.
- [ ] README and threat model completed.
- [ ] Route, identity, service name and policy data contracts agreed.
- [ ] Runtime/tool versions and safe lab scope recorded.
- [ ] Student-specific configuration and evidence rules communicated.
- [ ] Gate 01 prerequisites and proof requirements agreed.

**Next deliverable:** root `README.md`, the student-facing introduction and operating sequence.

---

This directory document is the proposed source organization for Project 9. It describes intended files, not a deployed cluster, a completed repository, or passing tests. The foundation Epic is the review point for naming and structural decisions.

