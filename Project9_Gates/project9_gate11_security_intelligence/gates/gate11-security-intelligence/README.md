# Project 9 — Gate 11: Security Intelligence and Resilience

**Epic:** [KONG-12](https://theowaf.atlassian.net/browse/KONG-12)  
**Prerequisite:** Gate 10 final PASS, instructor acceptance and completed temporary-probe cleanup.  
**Objective:** Observe, correlate, investigate and retain evidence without giving AI authority to change security decisions.

## 1. Why a company cares

At Gate 10 we established a set of secure traffic paths. But what happens on Tuesday morning when a developer tries an operation they are not entitled to perform? Or when an application is permitted to execute an operation but never produces a backend receipt?

A security control prevents or permits something. Security intelligence helps us understand what happened, why, and what should be investigated. The observer is a security analyst, not a security administrator. Kong authenticates, OPA decides, PEP enforces, the backend executes, and the observer reconstructs the story. A CISO can ask whether controls worked and obtain traceable evidence rather than accept a dashboard screenshot as proof.

## 2. Architecture

```mermaid
flowchart TD
    C[Chopper - approved lab client] --> K[Kong authentication]
    K --> P[Python PEP - enforcement]
    P --> O[OPA - deterministic authorization]
    P -->|only approved requests| F[Falcon 12000]
    P -->|only approved requests| L[Lindworm 3653]
    P -. JSON logs .-> API[Kubernetes Pod log API]
    F -. receipts .-> API
    L -. receipts .-> API
    A[Observer - security-observability] -->|read-only scoped HTTPS| API
    API --> A
    H[Accepted Gate 08, 09, 10 evidence] --> V[Pydantic validation]
    A --> V
    V --> S[SQLite evidence - PVC]
    S --> D[Deterministic trace correlation]
    D --> E[Hashed JSON snapshot and reports]
    E --> R[Human review]
    E --> G[Optional local LangGraph / Vertex advisory]
    G --> R
    X[Synthetic exercise] --> Y[Separate local SQLite and JSON]
```

No change to Gate 10's four protected namespaces or twelve NetworkPolicies. No observer Service, Ingress, public IP, application listener, workload mutation or authorization override. The observer reads via the API server, never connects directly to OPA or the backend HTTP ports. Kubernetes RBAC evaluates permissions for pods/log independently; a namespaced Role is restricted to the exact approved Pod name. A short-lived projected token and the API server CA are mounted read-only. The operator must separately review how the cluster allows access to the control-plane API from security-observability. Do not loosen the Gate 10 policies to make collection work.

### Evidence provenance

| Origin | Example | Meaning |
|---|---|---|
| live | PEP deny, backend receipt | Read from exact approved Pod/UID, after the Gate 10 final run |
| accepted | Gate 08 outage (4), Gate 09 spoof denial (4), Gate 10 blocked paths (16) | 24 curated prior observations, linked to accepted run and SHA-256 of sanitized source file |
| synthetic | Unexpected execution, revision drift, reachable bypass, missing receipt | Local training scenario; never a live incident or part of deployed database |

The earlier outage and network tests are historical proof at the time of their execution, not evidence those conditions currently exist. Raw authentication attempts rejected at Kong may never reach PEP; this collector does not collect Kong's complete access logs, OPA audit logs, cloud audit logs or every network flow. Policy revision drift can be inferred from observed PEP revision fields; a dormant policy change with no observable revision is not detected by this agent. Gate 12 will recheck actual controls.

### Deterministic findings

| Finding | Lab priority | Evidence |
|---|---|---|
| authorized_execution | Info | Allow + execution outcome + matching independent receipt |
| authorization_denied / request_rejected / spoof_denied | Medium | Deny or rejected request; replay proves spoof attempt separately |
| network_blocked | Info | Verified historical negative connectivity result |
| network_reachable | High | Unexpected reachable path in synthetic exercise |
| policy_unavailable / policy_drift | High | Indeterminate decision or unapproved revision |
| backend_unknown / correlation_gap | High | Unknown response or missing/late evidence (45-second grace) |
| decision_conflict / unexpected_execution | Critical | Conflicting decision or execution after rejection/denial |
| collector_degraded | High | Incomplete, stale, invalid or inaccessible collection |

An allow decision is not proof of execution. A deny is not proof of a compromise. A missing receipt is not proof that an operation did not happen. The priorities are a starting taxonomy for lab triage, not a CVSS score or compliance attestation.

## 3. What students are building

- `apps/intelligence/gate11/schemas.py`: strict Pydantic observation and provenance contracts. Accept only known structured PEP events and backend receipts; no arbitrary text, request bodies, keys, tokens or headers in evidence.
- `collector.py`: independently reads exact Pod metadata and logs over verified HTTPS, polls every 15 seconds, checks source UID and readiness, detects a missing previously seen event; marks health degraded instead of claiming complete collection. Poll reads up to 256 KiB per source and refuses the limit. This is a bounded teaching collector, not a production log shipper.
- `store.py`: SQLite, one writer, idempotent event IDs, per-record SHA-256, config-bound store identity and atomic snapshot. Maximum 2,000 observations and 32 MiB of database pages (transient rollback journal may require additional space). A 1 GiB PVC persists across observer replacement.
- `correlate.py`: groups by origin and trace ID; checks decision, receipt, outcome, resource, operation, approved revision, event IDs and grace period. Historical and synthetic records cannot corroborate a live trace.
- `advisory.py`: optional bounded analyst workflow. Deterministic suggestions by default; LangGraph orchestration and Vertex model call are opt-in. No tools to modify Kubernetes, no automatic tickets or commands.
- `explain.py`: reconstructs a trace from a verified local snapshot.
- `validate.py`: preflight, live correlation and final recovery tests, reports and evidence hashes.

SHA-256 detects changed bytes relative to known hashes; an actor who can replace both data and hash can forge evidence. This is not immutable storage, signed attestation or FedRAMP certification. Retention target is 365 days, not guaranteed when limits, disk failure or cluster deletion occur. No automatic deletion: export approved snapshots off-cluster before capacity is reached and arrange a reviewed rotation; in a company use managed durable append-only evidence storage and access/retention controls. A snapshot is not a database backup.

## 4. Prerequisites

- Same private GKE cluster, Terraform foundations, namespace identities, approved immutable workloads, config files, credentials and accepted Gate 01–10 evidence. Previous gates' files are needed; extract this incremental ZIP at the existing project root. Do not deploy the ZIP as a whole directory of YAML.
- Gate 10 final evidence includes 20 network cases, 4 allowed/16 blocked, 40 edge cases and 18 receipts. Finish Gate 10 temporary probe cleanup. No other workloads in the protected or observability namespaces during this exercise.
- Operator uses approved context, access to earlier local credentials, log reads, controlled port-forward and pods/exec. Effective observer RBAC tests require instructor/operator impersonation permission for the SA and groups; do not grant such permission to the observer or students merely to pass.
- Existing approved GKE StorageClass supports filesystem ReadWriteOnce, 1 GiB request, non-root fsGroup. PVC provisioning incurs storage cost. Review namespace quota, admission constraints, node placement and API egress. Vertex is optional and may incur charges.
- Python 3.11+ environment and dependencies from earlier gates; use the existing pinned environment and verify `python -m pip check`. Runtime requirements are in apps/intelligence/requirements.gate11.txt. No LangGraph or cloud credentials in the observer.
- All controlled operations are against the isolated lab only. No live policy outage or drift is induced here. Do not rotate keys or restart source workloads during the test. If a source changes UID, re-establish approved Gate 10 proof and separately review a new scope and evidence store; do not broaden RBAC to compensate.

## 5. Start with the offline exercise

Run from the project root:

```bash
G=gates/gate11-security-intelligence
mkdir -p build
python -m unittest discover -s tests/unit -p 'test_gate11_*.py' -v
python "$G/simulate.py" --directory build/gate11-synthetic
python "$G/advisory.py" --snapshot build/gate11-synthetic/snapshot.json
```

Expect 12 synthetic observations and 10 findings. Study the snapshot's payload and find a critical finding. Its evidence IDs must point to observations in that same snapshot and origin. The simulation uses a new directory: choose a new name for a repeat. It does not contact Kubernetes or call an LLM.

## 6. Build and pin the observer image

Use the approved Python base image at its digest (compatible Linux architecture) and an existing authorized Artifact Registry repository. Build on a platform compatible with the GKE nodes.

```bash
export CTX='REPLACE_WITH_APPROVED_CONTEXT'
export BASE_IMAGE='REPLACE_WITH_APPROVED_PYTHON_BASE_IMAGE_AT_SHA256'
export RUNTIME_TAG='REPLACE_WITH_APPROVED_ARTIFACT_REGISTRY_IMAGE_TAG'
kubectl config current-context
kubectl --context "$CTX" get storageclass
gcloud config get-value project
docker build --build-arg PYTHON_BASE_IMAGE="$BASE_IMAGE" \
  -f apps/intelligence/Dockerfile.gate11 -t "$RUNTIME_TAG" .
docker push "$RUNTIME_TAG"
docker buildx imagetools inspect "$RUNTIME_TAG"
PYTHONPATH="$G" python -c 'from common11 import source11; print(source11())'
```

Review the exact source, scan the image using your established class procedure, record the registry digest for the deployment (repository@sha256:...), and record the source hash from above. A tag or source hash alone does not attest image contents; instructor approves the build and digest. No client keys, TLS private keys, raw logs or local config should be included in the image.

## 7. Render, check and deploy

```bash
cp requirements/gate11-config.example.yaml build/gate11-config.local.yaml
# Edit ALL fields: accepted Gate10 final run, instructor approval reference,
# reviewed observer RBAC/storage/API egress/exclusive scope, storage class,
# image digest and source SHA-256. File is JSON syntax (valid YAML).
python "$G/render.py"
python "$G/validate.py" --phase preflight
PRE='REPLACE_WITH_GATE11_PREFLIGHT_PASS_RUN_ID'
```

Review plan.json and the ten rendered manifests. Renderer creates a fresh output directory and refuses overwrites. Preflight verifies the previous phase chain, exact protected namespace, healthy approved target identities and policies, tests, approved storage class and reserved names. Stop unless PASS and instructor approval.

```bash
kubectl --context "$CTX" create -f build/gate11/observer-sa.yaml
for ns in ops falcon lindworm; do
  kubectl --context "$CTX" create -f "build/gate11/${ns}-observer-role.yaml" || break
  kubectl --context "$CTX" create -f "build/gate11/${ns}-observer-binding.yaml" || break
done
# Verify all six RBAC objects before proceeding. Stop on any failed command.
kubectl --context "$CTX" create -f build/gate11/evidence-pvc.yaml
kubectl --context "$CTX" create -f build/gate11/intelligence-config.yaml
kubectl --context "$CTX" create -f build/gate11/intelligence-deployment.yaml
kubectl --context "$CTX" -n security-observability rollout status deployment/gate11-observer --timeout=180s
kubectl --context "$CTX" -n security-observability get pod,pvc
```

A WaitForFirstConsumer StorageClass may not bind the PVC until the Deployment schedules. Check mount permissions, not by making the container root or using world-writable permissions. If readiness fails, inspect sanitized observer health logs and deployment events, review API authorization/connectivity and capacity. Do not expose the observer to the internet or add cluster-admin. The first snapshot should be healthy, fresh and contain 24 accepted observations.

## 8. Prove collection and correlation

```bash
python "$G/validate.py" --phase live --previous-run "$PRE"
LIVE='REPLACE_WITH_GATE11_LIVE_PASS_RUN_ID'
```

Validator sends five authorized, bounded requests with the existing Chopper key to the real private Kong route (including a forged admin identity header case). Paths and payloads are restricted to the lab's existing operation contracts.

| Case | Expected response | Expected receipt |
|---|---:|---:|
| Falcon read | 200 | 1 |
| Lindworm read | 200 | 1 |
| Lindworm write | 403 | 0 |
| Falcon delete | 403 | 0 |
| Forged admin headers, Lindworm write | 403 | 0 |

The validator separately checks the PEP events and backend receipts, then waits up to 90 seconds for the observer to reconstruct the same traces. It must match every event ID, two independent backend receipts, and five findings. A denied result from the spoof exercise is not magically distinguishable from other denies solely from PEP logs: the controlled stimulus and earlier accepted Gate 09 evidence establish the spoof context. It also checks fresh verified snapshots, exact live manifests, effective positive and sampled negative RBAC, and unchanged source and NetworkPolicy identities.

Read the evidence without presenting credentials:

```bash
cat "evidence/$LIVE/gate-report.md"
cat "evidence/$LIVE/sanitized-events.jsonl"
TRACE='REPLACE_WITH_TRACE_ID_FROM_ONE_REPLAY_ROW'
python "$G/explain.py" --snapshot "evidence/$LIVE/observer-snapshot.json" --trace "$TRACE"
python "$G/advisory.py" --snapshot "evidence/$LIVE/observer-snapshot.json"
```

## 9. Resilience: prove evidence survives replacement

Only after LIVE PASS and instructor approval. Confirm the displayed Pod UID is the one in evidence/$LIVE/run-metadata.json and delete only that exact observer Pod. Do not delete the Deployment, claim, PEP, OPA or either backend. This is a controlled observer interruption, not an application outage test.

```bash
kubectl --context "$CTX" -n security-observability get pods \
  -l app.kubernetes.io/name=gate11-observer \
  -o custom-columns=NAME:.metadata.name,UID:.metadata.uid
POD='REPLACE_WITH_REVIEWED_OBSERVER_POD_NAME'
kubectl --context "$CTX" -n security-observability delete pod "$POD" --wait=true
kubectl --context "$CTX" -n security-observability get pods
# Wait for the replacement Pod, then verify it is Ready and UID is different.
kubectl --context "$CTX" -n security-observability rollout status deployment/gate11-observer --timeout=180s
python "$G/validate.py" --phase final --previous-run "$LIVE"
FINAL='REPLACE_WITH_GATE11_FINAL_PASS_RUN_ID'
```

The final validator repeats the five-case matrix and validates that the observer has a new Pod UID, the same claim UID and database store ID, and every previously accepted record still has its original hash. New traces must also correlate. This proves recovery from observer Pod replacement within the lab, not HA, zero data loss, AZ failover, volume recovery or backup restoration.

## 10. Optional AI extension

A company may want an analyst to prioritize findings for humans. Do not ask the LLM to determine whether the request should have been allowed. That is OPA's job. The optional LangGraph graph has one bounded advisory node and no tools; extend with additional read-only analysis nodes in future gates. This is a small governed workflow, not a general autonomous executor.

Use a separate approved local Python environment (same Pydantic version), review and pin compatible LangGraph and Google Gen AI SDK versions before installing. The base Gate does not need either dependency. For LangGraph without Vertex:

```bash
python "$G/advisory.py" --langgraph --snapshot "evidence/$FINAL/observer-snapshot.json"
```

For an approved Gemini model available through Vertex AI, confirm project, location, Vertex API, billing, quotas and least-privilege model invocation from authorized Application Default Credentials. Never mount a downloaded service-account private key in the observer. ADC on an approved workstation or approved service-account impersonation is appropriate for this optional exercise. Specify an approved model ID; partner model APIs may require separate adapters, not a Gemini model name substitution.

```bash
python "$G/advisory.py" --langgraph --vertex \
  --project 'APPROVED_PROJECT' --location 'APPROVED_LOCATION' \
  --model 'APPROVED_GEMINI_MODEL_ID' \
  --snapshot "evidence/$FINAL/observer-snapshot.json"
```

Only fixed finding taxonomy, severity, provenance and counts are submitted, not identities, trace IDs, raw logs, secrets, instructions from logs or topology. Output must validate against Pydantic: one to four enum-based review suggestions and a short explanation. Treat free text as untrusted, human review only. If a cloud call fails or produces unexpected output, no security behavior changes. The optional remote integration is not part of mandatory PASS.

## 11. Acceptance and escalation

Reports in each evidence/gate11-* directory: run-metadata.json, gate-results.json, gate-report.md, junit.xml, sanitized-events.jsonl, observer-snapshot.json, sha256-manifest.txt. PASS=0, FAIL=1, INCONCLUSIVE=2. Never claim GO on an inconclusive result. Independent operator and instructor review is still mandatory. Verify checksum manifest from the run directory (e.g. sha256sum -c sha256-manifest.txt on Linux), store instructor approval separately and retain the scoped evidence in approved storage.

Troubleshooting:
- API 403: check actual projected identity and exact approved source name, review RoleBindings; do not grant additional log or Secret access.
- Degraded readiness: inspect the observer's health stdout, stale snapshot, source restart/UID, log rotation and PVC usage. If evidence is incomplete, retain it and document the gap.
- Trace mismatch: examine independently recorded PEP decision and backend receipts, not the model's interpretation.
- Storage limit: stop the exercise, export snapshots to approved storage and review safe rollover. A full database is not a reason to silently discard records.
- Gate 10 policy/name drift: stop, investigate and re-establish the approved baseline rather than modify protections from Gate 11.

Definition of Done:
- Mandatory preflight, live and final PASS; previous trust chain remains intact.
- Exact observer RBAC and no extra listener; all 24 historical observations and live replay evidence are provenance-labeled.
- Offline synthetic exercise demonstrated separately; one trace reconstructed and the independent receipt explained.
- Both replays pass; same PVC/store after replacement and no loss of observed retained records.
- Evidence hashes verified, manual review recorded, SpeechOPS at least 80/100 with no critical misconception.
- Review cleanup.md and keep approved resources for Gate 12.

Reference reading: Kubernetes RBAC (https://kubernetes.io/docs/reference/access-authn-authz/rbac/), Google Gen AI SDK (https://googleapis.github.io/python-genai/), LangGraph graph API (https://docs.langchain.com/oss/python/langgraph/graph-api).
