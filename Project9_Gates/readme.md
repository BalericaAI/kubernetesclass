# Project 9 — OPA Runtime
## Two Kingdoms, One Law

**Daneel Center of Cloud, AI & DevOps**  
Kubernetes Security Engineering | GCP / GKE

[Architecture](architecture.md) · [Directory structure](directory.md) · [Project tracking in Jira](https://theowaf.atlassian.net/issues?jql=project%20%3D%20KONG)

> **Course status:** This README describes the target lab and the planned Gate sequence. The architecture and directory documents are the design baseline. Individual Gate instructions, implementation files and validators will be delivered progressively. Do not assume every directory, manifest or check already exists or has passed.

> **How this folder maps to the target layout:** Each `project9_gateNN_*` folder in this directory is one delivered slice of the single `Project9_OPA_Runtime/` tree described in [directory.md](directory.md). The slices share the same relative structure (`gates/`, `apps/`, `policies/`, `manifests/`, `tests/`, `requirements/`) and contain no overlapping files, so you assemble your working root by copying each delivered slice into one project directory. Run all commands from that assembled root — later Gates build on earlier Gates' files (for example, Gate 08's image build copies Gate 07's `apps/pep/pep/` and `requirements/routes.json`).

## 0. Assemble your working directory first

You cloned the class repository; now build your working project root from the delivered Gate slices. Do this **once, before Gate 01**, from the directory that contains your clone (Git Bash on Windows, any shell on macOS/Linux):

```bash
git clone https://github.com/BalericaAI/kubernetesclass.git
mkdir Project9_OPA_Runtime

cd kubernetesclass/Project9_Gates
for d in project9_gate*/; do
  cp -r "${d}." ../../Project9_OPA_Runtime/
done
cp readme.md architecture.md directory.md threat-model.md .gitignore ../../Project9_OPA_Runtime/
cd ../../Project9_OPA_Runtime
```

Now confirm the assembly before doing anything else:

```bash
pwd                       # .../Project9_OPA_Runtime
ls                        # apps/ gates/ manifests/ policies/ requirements/ tests/ + the four documents
ls gates                  # gate01-environment ... gate12-assurance (all twelve)
ls apps/pep/pep           # the shared PEP package delivered by Gate 07
```

Three rules about the assembled root:

- **Work only in `Project9_OPA_Runtime/`.** The clone under `kubernetesclass/Project9_Gates/` is the pristine course delivery; don't edit it. If you ever need a clean copy of a file, it is there.
- **Copy order does not matter.** The slices contain no overlapping files (each file is owned by exactly one Gate), so the loop is safe to re-run after a `git pull` picks up newly delivered Gates.
- **Your local-only files stay out of Git.** `requirements/lab-config.local.yaml`, `build/`, credentials and evidence exports are created inside the assembled root during the Gates; never copy them back into the clone or commit them.

---

## 1. The problem we are going to solve

Imagine that a company has two applications: **Falcon** and **Lindworm**.

Both are important to the company. Both run on Kubernetes. Both are reachable through the same API gateway. Several employees have credentials to access the system.

Now imagine that Chewbacca is responsible for Falcon, but Darth Malgus is responsible for Lindworm.

Should Chewbacca be able to restart Lindworm simply because he has a valid API key?

**No.**

A valid credential answers the question, “Who is making this request?” It does not automatically answer, “Is this person allowed to perform this operation?”

This is a real problem in cloud security. Companies need to control which identities can perform which actions against which resources, without building a different security model for every application.

In Project 8, you learned about OPA/Gatekeeper and Kong. In Project 9, we will extend that knowledge into an application-level authorization system that makes decisions at request time.

You will build two applications, connect them to an authentication gateway, implement an authorization policy, enforce that policy in Python, restrict bypass paths using Kubernetes networking and demonstrate the results with evidence.

By the end, you should be able to explain not just what you installed, but why the company would pay an engineer to build it.

## 2. What you will learn

After completing the project, you should be able to:

- Explain the difference between authentication and authorization.
- Explain why an API gateway is only part of a security architecture.
- Deploy a standalone Open Policy Agent (OPA) runtime as a policy decision service.
- Write Rego policies that default to deny and use scoped identity data.
- Build a Python FastAPI policy enforcement application using Pydantic.
- Connect multiple Kubernetes services without creating unauthorized access paths.
- Handle policy service failure without silently granting access.
- Validate the behavior of network isolation, not just the existence of YAML.
- Correlate security events and produce useful audit evidence.
- Explain your design, troubleshooting process and business value in an interview.

These skills transfer to platform engineering, cloud security, DevSecOps, IAM, API security and the design of controlled AI agents.

The lab is intentionally deterministic at its core. You do not need a paid LLM API, Datadog, or an agent framework to complete the mandatory Gates.

## 3. Prerequisites

This is not an introductory Kubernetes installation lab. Your existing platform is a prerequisite, not a new deployment target.

### Infrastructure

- A functioning, authorized student GKE cluster, with networking and Terraform-managed infrastructure already established.
- Correct GCP project, Kubernetes context and permissions for the lab.
- The Project 8 Kong Gateway and OPA/Gatekeeper environment, or an instructor-approved equivalent.
- A CNI/network configuration that actually enforces Kubernetes NetworkPolicy.
- An approved container registry/build environment.
- An isolated lab endpoint and an approved HTTPS configuration for client access.
- Sufficient compute and storage for the workloads; a suitable persistent volume provisioner for Gate 11.

### Tools

- Git and a terminal.
- kubectl, and gcloud where appropriate for the existing environment.
- Python, a virtual environment and a container build tool.
- curl or an equivalent HTTP client.
- OPA/Rego tooling for policy development and tests.
- Python test tooling; k6 will be introduced for bounded load testing in Gate 08.

Use the reviewed versions recorded in `requirements/versions.yaml` when that file is supplied. Do not install arbitrary latest versions merely to make a command succeed.

### Knowledge

You should be comfortable explaining Namespaces, Pods, Deployments, Services, DNS, ServiceAccounts, Secrets, RBAC, container images, basic Python and HTTP status codes. Basic Linux and Git skills are expected.

If you do not understand these concepts, revisit the earlier labs. Do not ask AI to generate a solution and then advance without understanding it.

### Safety and cost

Use only your assigned student environment. No production clusters, customer data or real employee credentials. The mutation operations in this lab are simulations; do not attach them to actual deletion, Kubernetes administration or shell execution.

The lab does not require a commercial monitoring service, but your existing GKE nodes, persistent disks, traffic and any cloud resources still carry their normal costs. Follow your instructor's budget and cleanup instructions.

## 4. The architecture in normal language

```text
Approved lab client
       |
       | HTTPS + consumer API key
       v
  Kong Gateway  (authenticates identity)
       |
       v
  Python PEP, ops:8080 <---- true / false -----+
       |                                      |
       +---- policy decision request ----> OPA Runtime (PDP)
       |                                 policy-system:8181
       |                                 Rego + scoped IAM data
       |
       | only on explicit allow
       +---------> Falcon   :12000
       +---------> Lindworm :3653

All relevant components -> sanitized telemetry -> evidence
                                      |
                               Optional AI analysis
                               (no execution authority)
```

### Who does what?

| Component | Responsibility | Question it answers |
|---|---|---|
| Kong | Authentication and approved routing | Who is calling? |
| Python PEP | Validation, enforcement and controlled dispatch | Should this request execute? |
| OPA PDP | Deterministic Rego decision based on trusted data | Does policy allow it? |
| Falcon / Lindworm | Execute only the intended simulated business operation | What actually happened? |
| Gatekeeper | Kubernetes resource admission and audit policies | Is this Kubernetes configuration compliant? |
| Kubernetes RBAC | API permissions for users and service accounts | Who can operate Kubernetes itself? |
| NetworkPolicy | Approved network connectivity | Can this workload reach that workload? |
| Security intelligence | Observe, correlate and report evidence | What happened, and what should we investigate? |

PEP stands for **Policy Enforcement Point**. PDP stands for **Policy Decision Point**. OPA makes a decision; the PEP enforces it.

An OPA policy does not prevent a business operation unless something actually enforces its decision. Similarly, a Kubernetes NetworkPolicy is not a substitute for per-user application authorization.

### Kubernetes component map (target)

| Namespace | Service | Port |
|---|---|---|
| Existing Kong namespace (discover in Gate 01) | Existing Kong proxy | Approved HTTPS ingress |
| `ops` | `pep-service` | 8080 |
| `policy-system` | `opa-runtime-service` | 8181 |
| `falcon` | `falcon-service` | 12000 |
| `lindworm` | `lindworm-service` | 3653 |
| `security-testing` | Temporary Chopper test workload | No public service |
| `security-observability` (proposed) | Read-only collection and evidence workload | No public service |

The four protected application and decision services use internal ClusterIP services. The final trusted external route is through Kong to the PEP. Final isolation is not proven until Gate 10.

Internal transport protection must match the environment's trust level. Plain HTTP between isolated lab components is a teaching compromise, not a production security guarantee. Do not deploy the intermediate topology publicly.

## 5. Meet your users

The identities below are synthetic lab consumers. Each receives a distinct generated credential through the approved procedure. Do not embed real credentials in source code.

| User | Falcon role | Lindworm role |
|---|---|---|
| Chewbacca (`chewbacca`) | Operator | None |
| Darth Malgus (`darth-malgus`) | None | Operator |
| HK-47 (`hk-47`) | Auditor | Auditor |
| Chopper (`chopper`) — introduced at Gate 06 | Operator | Auditor |

### What do the roles allow?

| Operation | Operator | Auditor | No role |
|---|---|---|---|
| read | Allow | Allow | Deny |
| status | Allow | Allow | Deny |
| write (simulated) | Allow | Deny | Deny |
| restart (simulated) | Allow | Deny | Deny |
| delete (simulated) | Deny | Deny | Deny |

Role assignments are scoped to the resource. An operator in Falcon is not automatically an operator in Lindworm.

### Think before you build

Predict the expected outcome of these requests before opening the policy file:

| Consumer | Resource | Action | Expected |
|---|---|---|---|
| Chewbacca | Falcon | restart | Allow |
| Chewbacca | Lindworm | restart | Deny |
| Malgus | Falcon | read | Deny |
| HK-47 | Lindworm | status | Allow |
| HK-47 | Falcon | write | Deny |
| Chopper | Falcon | write | Allow |
| Chopper | Lindworm | write | Deny |
| Any listed consumer | Either | delete | Deny |

These are design expectations, not test results. The first three users produce a planned matrix of 30 combinations: 12 allowed and 18 denied. Adding Chopper produces 40: 18 allowed and 22 denied.

Additional tests cover missing and invalid credentials, unknown identities, malformed inputs, infrastructure failures, spoofed identity headers and attempts to bypass the approved path.

## 6. Understand the request lifecycle

Take Chewbacca requesting `POST /falcon/restart` as an example.

1. Kong authenticates the credential and supplies the authoritative consumer identity.
2. The PEP validates the identity, request method, resource and operation against fixed contracts using Pydantic.
3. The PEP asks OPA whether that principal is allowed to restart Falcon.
4. OPA evaluates Rego and trusted role data.
5. On an explicit Boolean `true`, the PEP sends the approved, simulated request to Falcon.
6. The backend records a receipt. The decision and execution outcomes are linked using a trace ID.

Now imagine exactly the same request for Lindworm. OPA returns `false`. The PEP denies the operation and **must not dispatch a request to Lindworm**.

What happens if OPA becomes unavailable? The PEP stops the request and reports an authorization dependency failure. It does not guess what OPA would have said.

| Result | Meaning in this lab |
|---|---|
| 2xx | Successful approved request; verify backend receipt |
| 401 | Missing or invalid authentication credential |
| 403 | Valid request explicitly denied by policy |
| 400 / 404 / 405 / 422 | Invalid request, unknown route, wrong method or validation failure, as defined by the interface |
| 503 | Policy decision unavailable or indeterminate; no dispatch |
| 502 / 504 | Possible backend failure after authorization; investigate the execution outcome |

An allowed decision is not proof that an operation completed. A backend timeout may leave execution outcome unknown. Do not retry mutations automatically or mistake an HTTP error for proof of zero side effects.

The policy server decision endpoint will be `POST /v1/data/kingdoms/authz/allow`. The complete request, response and failure contracts are documented in the architecture.

## 7. Start here: lab preparation

Read [architecture.md](architecture.md) and [directory.md](directory.md). The threat model will be provided before foundation sign-off. Review it before Gate 01.

From the intended parent directory of your class repository, enter the project directory once it has been supplied:

```bash
cd Project9_OPA_Runtime
pwd
git status --short
```

Confirm that this is your assigned repository and that the expected documents are present. If the directory or a planned file has not been delivered, stop and obtain the correct course materials. Do not fabricate placeholders just to make a check succeed.

The following commands are read-only starting checks; they do not install or change the cluster:

```bash
kubectl config current-context
kubectl cluster-info
kubectl get nodes
kubectl get namespaces
```

If using GCP CLI for your existing environment:

```bash
gcloud config get-value project
```

Compare the outputs with the expected project, cluster context and namespaces approved for your assigned lab. A successful command does not prove that you are working in the correct account. If the context is wrong, access is missing or the cluster is unavailable, stop and resolve it with the instructor. Do not switch context automatically or modify shared infrastructure.

Gate 01 will provide the detailed preflight, resource inventory, DNS/CNI verification and validation process. The commands above are only orientation.

## 8. The twelve Gates

A Gate is a milestone that you must be able to build, verify and explain. Complete each Gate before the next one. Gate 00 is the foundation review rather than an installation Gate.

| Gate | What you build or verify | Jira Epic |
|---|---|---|
| Foundation | Architecture, directory contract, student README, threat model, agreed versions and scope | [KONG-1](https://theowaf.atlassian.net/browse/KONG-1) |
| 01 — Environment | Verify your existing Kubernetes platform and prerequisites | [KONG-2](https://theowaf.atlassian.net/browse/KONG-2) |
| 02 — Falcon and Lindworm | Two protected backends, one shared FastAPI implementation | [KONG-3](https://theowaf.atlassian.net/browse/KONG-3) |
| 03 — Kong Authentication | Authenticate consumers and demonstrate the authN/authZ distinction in isolation | [KONG-4](https://theowaf.atlassian.net/browse/KONG-4) |
| 04 — OPA Runtime | Deploy standalone policy decision service; verify health and default-deny behavior | [KONG-5](https://theowaf.atlassian.net/browse/KONG-5) |
| 05 — Rego | Implement operation-level policy and baseline 30-case test matrix | [KONG-6](https://theowaf.atlassian.net/browse/KONG-6) |
| 06 — Data-Driven IAM | Add scoped roles, validated IAM data, Chopper and the expanded 40-case matrix | [KONG-7](https://theowaf.atlassian.net/browse/KONG-7) |
| 07 — Python PEP | Build strict validation, route mapping and enforcement; test with isolated doubles | [KONG-8](https://theowaf.atlassian.net/browse/KONG-8) |
| 08 — Distributed Authorization | Connect real OPA/backend clients; verify failure behavior and bounded load | [KONG-9](https://theowaf.atlassian.net/browse/KONG-9) |
| 09 — Gateway Integration | Establish Kong-to-PEP path and remove obsolete direct routes | [KONG-10](https://theowaf.atlassian.net/browse/KONG-10) |
| 10 — Network Isolation | Enforce required traffic edges and test 20 planned allow/block cases | [KONG-11](https://theowaf.atlassian.net/browse/KONG-11) |
| 11 — Security Intelligence | Collect, correlate and retain sanitized security evidence; optional advisory AI | [KONG-12](https://theowaf.atlassian.net/browse/KONG-12) |
| 12 — Security Assurance | Run final checks, verify restoration, report results and defend the architecture | [KONG-13](https://theowaf.atlassian.net/browse/KONG-13) |

### Why this order?

You need working applications before testing authorization. You need policy before enforcing its decisions. You need a functional enforcement path before isolating alternative paths. And you need trustworthy system behavior before asking an agent to analyze it.

This is incremental engineering, not a race to install everything.

## 9. Where everything lives

Read the full [directory specification](directory.md) before adding files.

```text
Project9_OPA_Runtime/
├── architecture.md
├── directory.md
├── README.md
├── threat-model.md       # planned foundation deliverable
├── requirements/         # contracts and version pins
├── gates/                # student instructions for Gates 01–12
├── apps/                 # Falcon/Lindworm, PEP, security intelligence
├── policies/             # Rego and scoped IAM data
├── manifests/            # canonical Kubernetes and Kong resources
├── tests/                # independent expected outcomes and validators
├── evidence/             # generated, sanitized reports
└── speechops/            # shared interview and assessment rubrics
```

For each Gate, navigate to its folder under `gates/` and follow its README after the instructor delivers it. Shared implementation belongs in the application, policy, manifest and test directories, not duplicate versions inside every Gate.

Do not run a recursive apply against all of `manifests/`. Gate 03's isolated authentication-only routes and Gate 09's target routes are mutually exclusive stages. Applying the target routes alone does not automatically delete old route objects. Follow the Gate-specific cutover and verification procedure. Keep all intermediate configurations isolated until the final network controls have been validated.

## 10. What counts as completing a Gate?

A deployment is not necessarily a working control. A running pod is not evidence that authorization works.

For every Gate:

- [ ] Read the objective, architecture and prerequisite.
- [ ] Record the expected behavior before executing tests.
- [ ] Review and implement the supplied code/configuration in your own approved environment.
- [ ] Run all mandatory positive and negative checks.
- [ ] Prove that unauthorized paths or operations do not occur where required.
- [ ] Retain sanitized, traceable evidence.
- [ ] Resolve failures and restore any temporary changes.
- [ ] Explain the design, the failure behavior and the business benefit during SpeechOPS.

A mandatory check that is skipped, unavailable, or missing evidence is **INCONCLUSIVE**, not PASS.

For example, returning HTTP 403 is useful, but it is not sufficient by itself. In this project, you must demonstrate that no matching backend dispatch occurred. Correlate gateway, enforcement, decision and backend evidence; if telemetry is incomplete, do not claim proof of non-execution.

The proposed master validator in Gate 12 is `tests/assurance/all_gates_checker.py`. Do not run it before it is delivered. Mandatory failure or inconclusive evidence blocks sign-off. Disruptive checks must be expressly enabled only in an instructor-approved disposable lab with a documented recovery procedure.

## 11. Evidence: what would an auditor ask for?

You should be able to answer:

- What test did you run?
- In which approved environment?
- Which policy version was active?
- What was supposed to happen?
- What actually happened?
- Where is the evidence?
- How do you know that the result belongs to this test run?

You will collect outputs using the following planned structure:

```text
evidence/<run_id>/
├── run-metadata.json
├── gate-results.json
├── gate-report.md
├── junit.xml
├── sanitized-events.jsonl
└── sha256-manifest.txt
```

Track stable test IDs, UTC timestamps, relevant source revisions, policy revision and expected/observed outcomes. Use trace IDs where the request flow supports them.

Keep all secrets, raw sensitive logs, tokens, credentials and private keys out of Git, evidence submissions, screenshots and Jira. Review reports before sharing them. The Gate 11 evidence store is persistent runtime state; the repository evidence directory contains approved exports, not a database committed to Git.

SHA-256 can support integrity verification against a trusted reference. It does not by itself prove who produced the evidence or that nobody replaced both the report and its digest.

This is an audit-oriented lab, not a claim of FedRAMP or other formal compliance certification.

## 12. SpeechOPS: become the engineer who can explain it

Every Gate has a planned `SPEECHOPS.md`. The reasoning is simple: an interviewer cannot assess an engineer's understanding by looking at a screenshot of kubectl alone.

At each milestone, practice explaining the component in your own words without reading generated answers.

### Recruiter example

**Question:** What did you build in this project?

A useful answer after you have actually implemented and verified it:

> I built an authorization architecture on Kubernetes. Kong authenticates the caller; a Python enforcement service validates the request and sends the authorization question to OPA. Rego evaluates the user's scoped role, and the enforcement service only dispatches the request if OPA explicitly allows it. I tested denied requests, outages and bypass attempts, and collected evidence of the outcomes.

Do not claim that you built or validated a Gate that you have not completed. A good interview answer includes what you personally implemented and what you actually measured.

### Technical interview questions

1. Why isn't a valid API key enough to authorize a restart?
2. What is the difference between the PEP, PDP and Gatekeeper?
3. Why does the PEP reject a missing or malformed decision rather than proceed?
4. How would you investigate a 503 after a healthy deployment?
5. Why doesn't a ClusterIP Service automatically prove isolation?
6. How do you prove the backend did not execute a denied operation?
7. Why should AI not be able to override a runtime policy decision?
8. What business risk does the architecture reduce?

Draw the request path. Point out the enforcement boundary, the decision boundary and the evidence path. Explain where each of your tests obtains its result.

### Final defense

The proposed final SpeechOPS score is 100 points: architecture and trust boundaries (30), implementation/evidence (25), troubleshooting and failure modes (20), operational security tradeoffs (15), and business communication (10). Target 80/100 with no critical security misconceptions. An instructor reviews the defense.

## 13. Responsible use of AI

AI is a valuable assistant for explaining an error, reviewing a design or helping you explore alternatives. It is not a substitute for your ability to program, troubleshoot and explain.

Before asking a model to solve a problem:

1. Identify the failing component.
2. Read the error and inspect the relevant logs or code.
3. Form a hypothesis and attempt an appropriate, safe check.
4. Ask a specific question if needed.
5. Verify the proposed fix and explain why it works.

Never send credentials, private telemetry or other sensitive data to an AI service.

Gate 11 may optionally add LangGraph or an AI analyst to summarize findings. The system must continue to enforce authorization without that analyst. The AI does not change IAM, modify Rego, execute protected operations or mark Gates as passed.

This distinction will matter when you build secure MCP servers and deterministic governance systems in later projects.

## 14. Think beyond the lab

After completing the mandatory Gates, consider how you could adapt the pattern for your own company:

- Add an approved new application or operation without granting everyone access.
- Introduce time-bound roles through reviewed identity data and deterministic policy.
- Collect decision metrics and analyze repeated authorization failures.
- Add an approved ticketing or notification integration for verified findings.
- Replace the teaching credentials with an enterprise identity mechanism.
- Extend the architecture to a secure MCP gateway and governed agent tools.

Every extension needs a new threat review, contract, positive and negative tests, and evidence. Do not weaken the original trust boundaries to make a demo easier.

Future projects will build on this approach: secure MCP ingress (Project 10), a Deterministic Governance Core (Project 11), and advisory agentic Kubernetes security operations (Project 12). Those are proposed next projects, not prerequisites for this lab.

## 15. Troubleshooting, cleanup and final handoff

When a Gate fails, stop progressing. Read the appropriate Gate instructions, narrow the failing boundary and collect sanitized evidence. Do not delete files or resources at random. Do not disable a security control merely to turn a failed check green.

After testing, restore temporary changes and rerun relevant checks. At project completion, preserve the required evidence and remove only lab resources identified as owned by this project and approved for cleanup. Keep existing Project 8 infrastructure, shared services and Terraform remote state intact unless the instructor explicitly directs otherwise. Confirm cloud cost exposure has been addressed in your own environment.

### Final project deliverables

- Reviewed source code and policy configuration.
- Reproducible Gate instructions and test results.
- A demonstrated end-to-end trusted authorization path.
- Evidence of failure handling, denied operations and blocked bypass paths.
- Final assurance report and instructor-reviewed SpeechOPS defense.
- A concise explanation of business value, limitations and possible next improvements.

**The objective is not to memorize twelve Gates. The objective is to leave the class able to design, build, verify and explain a controlled security system.**

---

## Next step

Complete the foundation review, including the threat model, safe lab scope, version pins and engineering contracts. Then begin `gates/gate01-environment/` when the instructor supplies it.

**Two kingdoms. One law. No exceptions without an approved policy change.**

