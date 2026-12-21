# Project 10 — Gate 11: Agentic Security Intelligence

Epic: [KONG-66](https://theowaf.atlassian.net/browse/KONG-66). Active environment GKE / Vertex AI / Gemini. Optional inference adapter Bedrock / Claude; EKS deployment and live validation are future parity. Claude Code is a development assistant, not the runtime or authority.

## 1. The business problem

A company has hundreds of signals. A certificate may be expiring; an OAuth client may be failing authentication; a gateway may reject a call; OPA may deny access. A Level 1 analyst needs to know which observations matter, who should investigate, and what evidence supports the conclusion.

Think of an airport. The security officer decides who may enter a restricted area. Camera and alarm analysts help explain what happened. The analysts cannot grant access because they think a visitor looks legitimate.

Gate11 builds a **read-only security intelligence system**. Five specialists analyze structured evidence, rank supported recommendations and identify responsible teams. Independent verdict and severity remain unchanged. Nothing in an AI response can open a route, change a certificate or execute an MCP tool.

Gate10 reports a specific past assessment window, not current production traffic. A deliberate test denial is not an actual attack. A clearly synthetic incident teaches incident prioritization. Continuous Cloud Logging/Pub/Sub/Falco ingestion, active certificate monitoring, and automated notifications are extensions for a separate reviewed collector.

## 2. Architecture

```mermaid
flowchart TD
  G["Gate01–10 accepted evidence"] --> V["Independent evidence validation"]
  S["Synthetic incident: mock only"] --> V
  V --> P["Pydantic sanitized facts"]
  P --> D["Deterministic verdict / severity"]
  P --> L["LangGraph workflow state"]
  L --> C["CrewAI: bounded triage assignments"]
  C --> A["Certificate Guardian"]
  C --> B["Gateway Telemetry Analyst"]
  C --> M["MCP Guardian"]
  A --> R["CrewAI: Risk & Compliance"]
  B --> R
  M --> R
  R --> E["CrewAI: Remediation Advisor"]
  C --> GCP["Vertex Gemini"]
  R --> GCP
  E --> GCP
  GCP -. "Explicit alternative; no fallback" .-> AWS["Bedrock Claude"]
  E --> Z["Pydantic output and citation check"]
  D --> Z
  Z --> H["LangGraph interrupt: human review"]
  H --> O["Offline dashboard / metrics / handoff"]
  L <--> Q["SQLite checkpoint on private PVC"]
  GCP <--> N["Durable per-role invocation ledger"]
```

CrewAI explicitly assigns specialist tasks, rather than enabling agent-driven delegation, tools, code execution, manager LLM, external memory, planning or a second orchestration loop. LangGraph alone owns stage state, checkpoints, recovery and review pause. SQLite is workflow state, **not the authoritative business evidence store**. The small invocation ledger protects the call budget.

| Agent | Input | Output / team |
|---|---|---|
| Certificate Guardian | Certificate / CRL test counts, synthetic TLS signals | Key lifecycle and revocation evidence / PKI |
| Gateway Telemetry Analyst | Gateway receipts, TCP observations, synthetic errors | Gateway/network investigation / platform/SRE |
| MCP Guardian | Policy decisions, denied dispatch, synthetic identity signals | Authentication/tool-authorization triage / AI platform |
| Risk & Compliance Analyst | Scoped facts, prior validated choices, deterministic severity | Ranked evidence gaps or incident priorities / SOC, audit |
| Remediation Advisor | Scoped facts and previous validated choices | Human-reviewed next steps / change or incident owner |

## 3. Deterministic and inference boundaries

1. Verify actual Gates01–10 live PASS reports, SHA256 sidecars, configs and each predecessor link, Gate10 threat register, 29 case and receipt inventories.
2. Project numeric facts to a strict Pydantic Evidence object. No raw log prose, request UUIDs, JWTs, keys, certificates or payloads cross the model boundary.
3. Bind the sanitized evidence and explicit model/provider to the run ID. No silent provider switch or reuse of a checkpoint with new input.
4. Model chooses one or two recommendation codes from a scoped catalog and their exact fact citations; Pydantic rejects extra fields, wrong IDs and foreign codes. Code renders approved text and responsible owner. Model ranking is advisory, not measured fact or policy authority.
5. Independently compute severity and source verdict. Unknown/unavailable provider or malformed output is DEGRADED, not permission.

| Independent lab condition | Priority |
|---|---|
| Synthetic unexpected dispatch > 0 | CRITICAL |
| Otherwise synthetic PDP unavailable > 0 | HIGH |
| Otherwise synthetic TLS, OAuth or tool denials > 0 | MEDIUM |
| Accepted Gate10 historical assessment | REVIEW |

This is an educational rule, not production CVSS or compliance certification. The live report carries the historical Gate10 verdict separately. Deferred/partial threat entries remain residual review items. Five logical provider invocation slots maximum per run, one per role; reserve before call. Cache only parsed choices. If response is ambiguous after a crash, mark interrupted, never retry automatically. SDK retries configured to one attempt; this is not a guarantee of exactly-once billing. Review never invokes a model.

## 4. Prerequisites

- Extract gate11 beside gate01–gate10. Complete Gate10 live acceptance/cleanup. Retain each actual config at gateXX/config/gateXX.local.json, report at gateXX/evidence/live.json and SHA256 sidecar. Preserve bytes and correct report filename. Retain original Gate10 threats.json.
- Isolated student project, original GKE cluster, Workload Identity Federation, private Google API DNS/VIP, Gate09 Vertex-only policy, original vertex-probe-sa, project10VertexProbe custom role (Gate01 Terraform). Review inherited/group IAM separately.
- Python 3.12 on Linux or WSL (flock/SQLite), Docker/buildx, Artifact Registry, kubectl and gcloud. Separate Gate11 venv because CrewAI requires Pydantic <2.13; earlier gates remain unchanged.
- Approved explicit Gemini model/region from Gate01; billing, access and quota. Instructor-approved Python base digest and image review. Approved RWO StorageClass, retention and encryption at rest. A PVC incurs cost until retired.
- Reviewer can read Kubernetes inventory, logs, IAM, GKE and impersonate KSA for RBAC checks; runtime agent receives none of those administrative rights.

## 5. Mock validation (no model API)

From gate11/:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.lock.txt
python -m pip check
python -m unittest discover -s tests -v
python scripts/validate_gate11.py mock --report evidence/mock.json
```

Actual CrewAI and LangGraph orchestrate mock provider choices. The synthetic incident has 9 TLS rejections, 12 OAuth rejections, 4 policy denials, 2 PDP failures and 1 unexpected dispatch. It remains TEST_ONLY. No claim of actual attack.

Demonstrate persistent review with a new run:

```bash
python scripts/prepare_gate11.py --phase mock --spec config/mock.local.json
export PYTHONPATH="$PWD/src"
python -m p10_intel.cli --spec config/mock.local.json --state state-demo --action start
python -m p10_intel.cli --spec config/mock.local.json --state state-demo --action acknowledge
```

Expect AWAITING_REVIEW then ACKNOWLEDGED, five attempts, execution_authorized=false. Close process between commands. Acknowledgement means "reviewed the advisory," not "execute remediation."

Fault scenarios (each exits nonzero with DEGRADED):

```bash
python scripts/prepare_gate11.py --phase mock --spec config/offline.local.json
python -m p10_intel.cli --spec config/offline.local.json --state state-offline --mock-mode offline
python scripts/prepare_gate11.py --phase mock --spec config/bad.local.json
python -m p10_intel.cli --spec config/bad.local.json --state state-bad --mock-mode bad
```

No acknowledgement for degraded results. Investigate and begin a separately approved new run rather than wiping ledger.

## 6. Build and prepare GKE

This inference-only workload does not connect to gateway, PKI, MCP, Keycloak or backends. Transport leaves need not be refreshed solely to analyze **historical** reports. Refresh them using the established procedure before any new live MCP regression, e.g. Gate12. Historical Gate10 evidence is not proof of present health.

Gate09 inference label: project=project10, p10-gate09-role=vertex. Reuse vertex-probe-sa and direct WIF, automount false; no SA JSON key, Secret mount, public Service, Ingress, NetworkPolicy change or role binding. Jobs use nonroot 10001, read-only root, dropped capabilities, seccomp, limits, private PVC and finite deadline. Five attempts total.

```bash
set -e
export CTX='gke_PROJECT_LOCATION_CLUSTER'
kubectl config current-context
export PROJECT='YOUR_APPROVED_GCP_PROJECT'
export AR_LOCATION='us-central1'
export REPOSITORY='YOUR_APPROVED_REPOSITORY'
export TAG="$AR_LOCATION-docker.pkg.dev/$PROJECT/$REPOSITORY/gate11-intel:v1"
export PYTHON_BASE='python:3.12-slim@sha256:REPLACE_WITH_APPROVED_BASE_DIGEST'
gcloud auth configure-docker "$AR_LOCATION-docker.pkg.dev"
docker buildx build --platform linux/amd64 --build-arg "PYTHON_BASE=$PYTHON_BASE" --provenance=false --load -t "$TAG" .
docker push "$TAG"
gcloud artifacts docker images describe "$TAG" --project "$PROJECT" --format=json
```

Choose correct node architecture. Extract actual digest from Artifact Registry response; use approved single-platform manifest digest for imageID comparison. Scan/review image and dependency provenance; lock pins versions, not artifact signatures. Base digest required.

```bash
export IMAGE="$AR_LOCATION-docker.pkg.dev/$PROJECT/$REPOSITORY/gate11-intel@sha256:REPLACE_WITH_ACTUAL_DIGEST"
export STORAGE_CLASS='standard-rwo'
kubectl --context "$CTX" get storageclass "$STORAGE_CLASS"
python scripts/prepare_gate11.py --phase live \
  --spec config/gate11.local.json --image "$IMAGE" --storage-class "$STORAGE_CLASS" --output rendered-live
```

Preparation rejects mixed/non-GCE nodes, wrong project/context, invalid lineage, altered network selector/rules, WIF/IAM mismatch or unexpected authorization. Reuses Gate01 read-only preflight; checks eight sensitive KSA RBAC denials including group impersonation, and direct project IAM grant. Prior Gate09 CNI evidence is historical. No broad egress added. Do not let arbitrary users submit pods with approved KSA/labels or modify PVC.

Review manifests. Apply ONLY input and start at first:

```bash
RUN_ID=$(python -c 'import json;print(json.load(open("config/gate11.local.json"))["run_id"])')
kubectl --context "$CTX" apply -f rendered-live/00-input.json
kubectl --context "$CTX" apply -f rendered-live/01-start.json
kubectl --context "$CTX" -n p10-observability wait --for=condition=complete "job/p10-g11-$RUN_ID-start" --timeout=500s
kubectl --context "$CTX" -n p10-observability logs "job/p10-g11-$RUN_ID-start" -c intel
```

Expect AWAITING_REVIEW, provider=vertex and five valid assessments. SDK obtains metadata ADC, checks DNS resolves inside private VIP, uses approved endpoint, one attempt and max 512 output tokens per specialist. Failed access, malformed or truncated output: stop, inspect and resolve; no Bedrock fallback or permissive policy alteration.

## 7. Durable review and recovery

Instructor reads recommendations, input evidence and residual risks. Explicitly acknowledge OR reject, never both.

```bash
kubectl --context "$CTX" apply -f rendered-live/02-acknowledge.json
kubectl --context "$CTX" -n p10-observability wait --for=condition=complete "job/p10-g11-$RUN_ID-acknowledge" --timeout=500s
```

To reject instead apply only 03-reject.json and inspect REJECTED. Kubernetes submission is instructor-controlled; record reviewer identity/time in change control. Acknowledgement is not execution or compliance approval. No model reruns.

If a Job was interrupted before stage completion, preserve failure evidence, confirm no writer running, then with instructor approval apply 04-resume.json once. It resumes pending nodes; completed ledger entries reused. Ambiguous requests cannot repeat and degrade. Completed degraded workflow needs a new reviewed run ID. Single-writer RWO SQLite lab, no HPA/parallel writers. Enterprise extension: PostgreSQL checkpointing, work leases, durable idempotency, independent evidence store, bounded scheduled collection (e.g., every five minutes) with budget and deduplication. No scheduler deployed here.

## 8. Independent live acceptance and GUI

```bash
python scripts/validate_gate11.py live --spec config/gate11.local.json \
  --image "$IMAGE" --storage-class "$STORAGE_CLASS" --report evidence/live.json
```

For a successful reviewed resume, add --assessment-job resume. Reviewer independently reconstructs lineage/manifests, checks current GKE/WIF/RBAC and selecting policies, immutable input, bound PVC, succeeded single owned Pod/image digest/spec, exactly one report record per phase and unchanged result through acknowledgement. It is verification of bounded inference and historical security evidence, not continuous security monitoring or signed attestation.

Open evidence/live-outputs/dashboard.html from the workstation (no external HTTP or scripts). metrics.prom is static Prometheus exposition, usable by a separately reviewed textfile collector. handoff.md is an optional draft to paste into Jira/Slack after human review; no token or webhook is stored, no automatic dispatch. No Datadog dependency.

## 9. Optional AWS route

Alternative BedrockProvider uses Boto3 Converse with an explicit region and approved Anthropic Claude model/profile. Static credential overrides rejected; requires EKS IRSA or Pod Identity credential method. GKE renderer intentionally refuses Bedrock. No GCP credential on EKS, no AWS credential on GKE, no automatic switching. Before optional EKS parity, provision and review private Bedrock endpoints, identity/least-privilege bedrock:InvokeModel, cluster network policy and approved data transfer. Cloud model may receive only approved sanitized evidence. Configure a new RunSpec with provider=bedrock, cloud=aws, model_id=actual approved Claude ID/profile, location=approved AWS region, project/api_cidr=null, fallback_enabled=false. Run the same CLI in an independently provisioned EKS workload. EKS manifests and live acceptance are deferred; adapter contract tested with mocked SDK.

## 10. Definition of Done

- [ ] Explain five specialists, CrewAI, LangGraph, Pydantic, deterministic policy and provider boundaries.
- [ ] Mock PASS, fault/recovery and human-review checks.
- [ ] GKE live PASS with five validated Vertex assessments, separate acknowledgement and exact evidence binding.
- [ ] Inspect dashboard and propose one additional scenario/recommendation; explain residual risks.
- [ ] Evidence and hash reviewed, no secrets retained; SpeechOPS and Claude Code exercise complete; instructor signs off.
- [ ] Cleanup only exercise resources; retain prior controls and accepted evidence.

References: [CrewAI custom LLM](https://docs.crewai.com/en/learn/custom-llm), [CrewAI crews](https://docs.crewai.com/en/concepts/crews), [LangGraph SQLite checkpointer](https://reference.langchain.com/python/langgraph.checkpoint.sqlite/SqliteSaver), [LangGraph durable execution](https://docs.langchain.com/oss/python/langgraph/durable-execution), [Google Gen AI SDK](https://googleapis.github.io/python-genai/), [Bedrock Converse](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html).
