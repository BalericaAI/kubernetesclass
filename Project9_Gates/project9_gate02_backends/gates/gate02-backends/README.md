# Gate 02 — Falcon and Lindworm
## Two Kingdoms, One Law · KONG-3

**Daneel Center of Cloud, AI & DevOps — Kubernetes Security Engineering**

[Project README](../../README.md) · [Architecture](../../architecture.md) · [Directory specification](../../directory.md) · [Threat model](../../threat-model.md) · [Jira KONG-3](https://theowaf.atlassian.net/browse/KONG-3)

## 1. Mission

Before you put a security gate in front of an application, you need an application that actually works. We are deploying two deliberately simple backends, Falcon and Lindworm. They are two independent workloads, not two completely different codebases. They use the same container image, but run in different namespaces, on different ports, with different service accounts and separate execution receipts.

Why? A company might operate dozens of internal APIs. Engineers should not have to redesign every application to introduce a common governance system. Later, Kong will provide the gateway, an enforcement component will request a decision from runtime OPA, and the backend will execute only an authorized request. For now, prove the backend behavior without confusing an application failure with a future policy denial.

**Business value:** reproducible services, predictable interfaces, smaller deployment and review workload, traceable operations, and independent recovery evidence. This is not yet a production-grade security boundary or a high-availability design.

## 2. Architecture

```mermaid
flowchart LR
    T["Temporary internal probe<br/>security-testing"]
    F["falcon-service<br/>ClusterIP :12000"]
    L["lindworm-service<br/>ClusterIP :3653"]
    FP["Falcon Deployment<br/>falcon namespace<br/>falcon-sa"]
    LP["Lindworm Deployment<br/>lindworm namespace<br/>lindworm-sa"]
    T --> F --> FP
    T --> L --> LP
    FP --> FL["Falcon JSON receipts / stdout"]
    LP --> LL["Lindworm JSON receipts / stdout"]
```

Both Deployments use the same digest-pinned FastAPI/Pydantic image. A label and environment variable select their individual identities. The Kubernetes Downward API supplies the Pod UID. Each Service uses a named target port and a precise selector.

The direct probe is permitted only in the approved isolated student cluster for this Gate. **ClusterIP is not authorization, and neither namespaces nor service accounts alone prevent cross-namespace HTTP traffic.** Gate 02 does not implement Kong routes, JWT, runtime OPA, policy enforcement, mTLS, or NetworkPolicy isolation. Do not publish these endpoints, use real operational commands, or extend them to production. Existing Project 8 Gatekeeper remains in effect; do not disable admission control to force this deployment to succeed.

## 3. Contract

| Method | Backend path | Result in Gate 02 |
|---|---|---|
| GET | /healthz | Liveness check; no execution receipt |
| GET | /readyz | Readiness check; no execution receipt |
| GET | /read | HTTP 200, synthetic read receipt |
| GET | /status | HTTP 200, synthetic status receipt |
| POST | /write | HTTP 200, simulated write; no changes |
| POST | /restart | HTTP 200, simulated restart; does not restart a Pod |
| DELETE | /delete | HTTP 200, simulated delete; removes nothing |

The future runtime policy will deny delete for all identities. The direct simulated delete test here exists to establish a known backend capability before the policy boundary is introduced. It must not be exposed to users. The real, controlled Pod replacement exercise below is a separate human-approved Kubernetes operation.

The five application operations accept no body or query parameters. Requests may carry one valid canonical UUID in the `X-Trace-ID` header; otherwise the application creates one when it is absent. Invalid or duplicate trace headers are rejected. Events have a unique execution ID even if a trace is reused; a trace ID is not an authentication credential or idempotency key. Error responses must not produce execution receipts. Later, the trusted enforcement component will set the authoritative trace identifier.

Read [the application README](../../apps/kingdoms/README.md) for the receipt contract and runtime design.

## 4. Prerequisites

- KONG-1 foundation reviewed; Gate 01 final automated PASS and independent instructor approval recorded. Keep its evidence directory and the original approved `requirements/lab-config.local.yaml`.
- Existing isolated GKE cluster, correct Terraform-managed networking, working DNS, namespace identities retained from Gate 01. No public route to Falcon/Lindworm.
- Working kubectl, gcloud, Python 3.12 for app tests, Docker/build capabilities and an approved container image registry (e.g., an existing Artifact Registry repository). Permission to push an image and GKE permission to pull it.
- Approved architecture-compatible Python 3.12 slim base image, specified by its SHA-256 digest. Review dependency pins, image provenance, scanner output, node architecture and release approval. Reject unresolved security findings according to class policy.
- Authorized scoped access to create and inspect the six workload objects, create/get/delete the temporary probe, get logs and EndpointSlices, and delete **one** approved disposable Falcon Pod for recovery. If permissions are missing, have the instructor perform the approved operation; do not grant yourself cluster-admin.
- Approved student lab data only. No actual customer data, production resources, cloud credentials inside the image, or shared service account keys.

The validation scripts require only the Python standard library plus installed kubectl and gcloud. The backend and local unit tests require the pinned Python dependencies. Neither Vertex nor an LLM is needed for this deterministic infrastructure Gate.

## 5. Install the Gate files and test locally

Extract the Gate 02 ZIP into the existing project root **after** Gate 01. It adds files; it does not replace the earlier Gate or foundation documentation. Review the diff.

```bash
cd Project9_OPA_Runtime
git status --short
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r apps/kingdoms/requirements-test.txt
python -m unittest discover -s tests/unit -p 'test_gate02_*.py'
```

Use Linux, macOS, WSL or Git Bash (adjust the virtual environment activation for Windows). The local suite covers application requests, independent probe expectations, trace/receipt matching, hardening, prerequisite evidence integrity, rendering and recovery comparison with synthetic fixtures. Local success is not a live GKE PASS.

One image, two deployments: do not build separate Falcon and Lindworm images unless a future approved requirement actually differs.

## 6. Build and review the image

Confirm the **approved** context and project before inspecting or operating on any cloud resource. Never copy the current values into the approved configuration simply to bypass the guard.

```bash
kubectl config current-context
gcloud config get-value project
CTX='REPLACE_APPROVED_CONTEXT'
GCP_PROJECT='REPLACE_APPROVED_PROJECT'
BASE_IMAGE='REPLACE_REVIEWED_PYTHON_3_12_SLIM_IMAGE_AT_SHA256_DIGEST'
TAG='REPLACE_APPROVED_REGISTRY_PATH/kingdoms:gate02-reviewed-revision'
```

Use your institution's approved registry authentication procedure. With the approved source revision and node architecture:

```bash
docker build --build-arg PYTHON_BASE_IMAGE="$BASE_IMAGE" \
  -t "$TAG" apps/kingdoms
docker push "$TAG"
docker buildx imagetools inspect "$TAG"
```

The build uses a non-root user and exact dependency versions, but those choices are not a vulnerability assessment or complete supply-chain guarantee. Review the base image, dependency availability, SBOM/scan results, image provenance, platform compatibility and permissions. Confirm the pushed digest in the approved registry. Use its immutable reference, in the form `REGISTRY/PATH/kingdoms@sha256:<64-hex-digits>`, not the tag in the deployment configuration. The same digest must be used for both kingdoms and the temporary probe.

## 7. Configure, preflight and render

```bash
mkdir -p build
cp requirements/gate02-config.example.yaml build/gate02-config.local.yaml
```

Edit the local file (JSON-compatible YAML); do not commit it. Set:
- `gate01_run_id`: the exact passing final run directory name produced by Gate 01.
- `gate01_acceptance_ref`: independent instructor approval reference, not a fabricated approval.
- `kingdoms_image` and `python_base_image`: reviewed immutable digest references.
- `image_review_ref`: actual review/scan/build evidence reference.
- `maximum_probe_age_minutes`: 60 by default; do not increase merely to reuse an old probe.

```bash
python3 gates/gate02-backends/validate.py --phase preflight
python3 gates/gate02-backends/render.py
```

Stop if preflight fails or is inconclusive. Review the generated evidence, including the Gate 01 namespace UIDs. Render creates seven manifests and a local plan with a unique probe run ID under `build/gate02/`; it does not deploy. An existing output directory is deliberately refused so that previous evidence is not silently overwritten.

Review live inventory and ownership with the instructor. Existing matching labels are **not** sufficient proof of ownership; if objects already exist, stop and reconcile manually. Verify permissions (examples):

```bash
kubectl --context "$CTX" auth can-i create serviceaccounts -n falcon
kubectl --context "$CTX" auth can-i create deployments -n falcon
kubectl --context "$CTX" auth can-i create services -n falcon
kubectl --context "$CTX" auth can-i create pods -n security-testing
kubectl --context "$CTX" auth can-i get pods/log -n falcon
kubectl --context "$CTX" auth can-i list endpointslices.discovery.k8s.io -n falcon
```

Repeat equivalent checks for Lindworm, plus workload and probe inspection, cleanup and the separately approved Falcon recovery. Inspect existing Kong route and access configuration with the instructor to confirm neither backend is reachable via an external route.

## 8. Deploy both kingdoms

Only proceed after the preflight and human review. Create only absent resources; the server dry run first checks admission against existing policies. Scope each command explicitly. Stop on any failure, and inspect before retrying. Do not run recursive apply against the entire project.

```bash
for resource in falcon lindworm; do
  for kind in sa deployment service; do
    kubectl --context "$CTX" create --dry-run=server \
      -f "build/gate02/kingdoms/$resource-$kind.yaml" || break 2
  done
done
```

If all six dry runs passed, create in this order (use a fresh Bash terminal with the approved CTX still set or re-set it):

```bash
for resource in falcon lindworm; do
  for kind in sa deployment service; do
    kubectl --context "$CTX" create \
      -f "build/gate02/kingdoms/$resource-$kind.yaml" || break 2
  done
done
```

Check the two rollouts and DNS-facing Services:

```bash
kubectl --context "$CTX" -n falcon rollout status deployment/falcon --timeout=180s
kubectl --context "$CTX" -n lindworm rollout status deployment/lindworm --timeout=180s
kubectl --context "$CTX" -n falcon get deploy,svc,pods -o wide
kubectl --context "$CTX" -n lindworm get deploy,svc,pods -o wide
kubectl --context "$CTX" -n falcon get endpointslices -l kubernetes.io/service-name=falcon-service
kubectl --context "$CTX" -n lindworm get endpointslices -l kubernetes.io/service-name=lindworm-service
```

Look for 1/1 Ready and internal ports 12000 and 3653 respectively. A running Pod alone is insufficient; a Service selector or target port can be wrong even while the container is healthy.

## 9. Probe actual application behavior

Create the temporary probe from the **rendered** file after reviewing the Pod and verifying that its name is unoccupied.

```bash
kubectl --context "$CTX" -n security-testing get pod gate02-backend-probe --ignore-not-found
kubectl --context "$CTX" create --dry-run=server -f build/gate02/testing/gate02-backend-probe.yaml
kubectl --context "$CTX" create -f build/gate02/testing/gate02-backend-probe.yaml
kubectl --context "$CTX" -n security-testing get pod gate02-backend-probe -w
```

Stop watching with Ctrl-C after completion. The probe must reach Succeeded, not just Running. Inspect the trace-correlated results:

```bash
kubectl --context "$CTX" -n security-testing logs gate02-backend-probe
kubectl --context "$CTX" -n falcon logs deployment/falcon --tail=30
kubectl --context "$CTX" -n lindworm logs deployment/lindworm --tail=30
python3 gates/gate02-backends/validate.py --phase verify --plan build/gate02/plan.json
```

The checker requires 24 independent HTTP cases: 12 per kingdom; 5 valid operations, 2 health checks and 5 negative cases (unknown path, wrong method, invalid trace, unexpected body and query). Ten successful operation responses must match ten independent backend stdout receipts by exact event and trace fields. It also checks that eight rejected requests carrying valid traces have no observed execution receipt; the two invalid trace cases cannot be matched by a valid UUID. Log collection is bounded and not a cryptographically signed or globally exhaustive audit system. A missing/malformed log or insufficient evidence is never accepted as success.

Record the passing **verify** run ID, both Deployment UIDs, both Pod UIDs and the temporary probe UID from run metadata. This is the recovery baseline, not final Gate completion.

## 10. Controlled recovery exercise

This exercise is optional to execute without instructor permission, but mandatory to **pass** the Gate. If permission is unavailable, report the Gate as incomplete. The POST /restart simulation is not a Kubernetes recovery test.

- Instructor confirms the student-owned disposable cluster, the exact Falcon Pod name and UID from the baseline, and the interruption is acceptable (one replica; brief service loss is expected). Review current ownership and UID again immediately before deleting. Stop if there is any mismatch, rollout or unexpected concurrent activity.
- Check the existing probe UID against the baseline. Remove the old probe only after retaining the evidence and following [cleanup.md](cleanup.md).
- Identify the Falcon Pod by exact approved labels and name (no wildcard delete). Confirm its UID, owner ReplicaSet and the associated Deployment UID; compare the live Lindworm UID with the baseline.

```bash
kubectl --context "$CTX" -n falcon get pods -l app.kubernetes.io/name=falcon -o wide
FALCON_POD='REPLACE_EXACT_APPROVED_FALCON_POD_NAME'
kubectl --context "$CTX" -n falcon get pod "$FALCON_POD" -o jsonpath='{.metadata.uid}{"\n"}{.metadata.ownerReferences}{"\n"}'
kubectl --context "$CTX" -n falcon get deploy falcon -o jsonpath='{.metadata.uid}{"\n"}'
kubectl --context "$CTX" -n lindworm get pods -l app.kubernetes.io/name=lindworm -o wide
```

Only after matching the reviewed baseline and obtaining approval, run the single named Pod delete:

```bash
kubectl --context "$CTX" -n falcon delete pod "$FALCON_POD" --wait=true
kubectl --context "$CTX" -n falcon get pods -w
```

Wait for the replacement to be Ready; Ctrl-C exits the watch. The Deployment controller recreates capacity. The original Deployment UID must remain unchanged, Falcon Pod UID must change, and Lindworm Pod UID must remain unchanged. This is a controlled replacement exercise, not an uptime SLA, proof of actual liveness-probe failure, or evidence of fault tolerance across zones.

## 11. Fresh probe, final evidence, sign-off

Generate a new plan/run ID and use **only its fresh probe**; do not recreate the workloads.

```bash
python3 gates/gate02-backends/render.py --output build/gate02-recovery
kubectl --context "$CTX" -n security-testing get pod gate02-backend-probe --ignore-not-found
kubectl --context "$CTX" create --dry-run=server -f build/gate02-recovery/testing/gate02-backend-probe.yaml
kubectl --context "$CTX" create -f build/gate02-recovery/testing/gate02-backend-probe.yaml
kubectl --context "$CTX" -n security-testing get pod gate02-backend-probe -w
```

When the probe has succeeded, exit watch and run:

```bash
BASELINE_RUN='REPLACE_PASSING_GATE02_VERIFY_RUN_ID'
python3 gates/gate02-backends/validate.py --phase final \
  --plan build/gate02-recovery/plan.json --baseline-run "$BASELINE_RUN"
```

A valid final run repeats the full live checks and the receipt correlation. It compares deployment and Pod UIDs, verifies the fresh probe and checks the Gate 01 evidence/config binding. If Lindworm also rolled, evidence is not valid for this isolated test: diagnose, obtain a new baseline, and repeat only with approval. Never edit metadata to achieve a PASS.

### Evidence and return codes

Each run writes a new directory `evidence/gate02-<lab-id>-<UTC>-<random>/`.

| File | Purpose |
|---|---|
| run-metadata.json | Lab, configuration hashes, image, phase, UIDs, baseline and probe identifiers |
| gate-results.json | Check-level PASS / FAIL / INCONCLUSIVE / REVIEW / DEFERRED |
| gate-report.md | Human-readable report |
| junit.xml | CI-compatible test results |
| sanitized-events.jsonl | Ten matched synthetic receipts on a successful verify/final; empty if receipt proof unavailable |
| sha256-manifest.txt | Detect accidental modification of evidence files |

Exit 0 = automated PASS, 1 = mandatory failure, 2 = incomplete/inconclusive (including invalid configuration). REVIEW items require a human and DEFERRED items are future Gate work. A local SHA-256 manifest is integrity checking, not authentication, notarization, immutable storage or proof of instructor approval. Store the evidence in a restricted location per the lab retention policy; do not commit local config, generated manifests or evidence.

### Definition of Done

- [ ] Gate 01 final evidence and human approval verified.
- [ ] Approved image digest, dependency/image review, both workloads and internal Services accepted.
- [ ] Both backends pass all 24 probe cases; 10 exact receipts; bounded negative checks.
- [ ] Passing pre-recovery verify run and independent instructor-controlled recovery, followed by passing final run.
- [ ] Final evidence and baseline archived, cleanup confirmed; human sign-off with actual evidence.
- [ ] SpeechOPS completed; no claim that Gate 02 enforces authorization or network segmentation.
- [ ] Jira stories updated only after actual work and review.

## 12. Troubleshooting

| Symptom | Investigate |
|---|---|
| Render/validator prerequisite fails | Approved Gate 01 final run, original config hash, namespace UID; obtain new Gate 01 proof if environment changed. |
| ImagePullBackOff | Immutable digest, registry pull identity, architecture, node egress, repository policy. Never embed registry secrets in the image. |
| Admission denial | Gatekeeper policy, resource limits, workload identity, Pod Security; fix the manifest or seek authorized review. |
| Running but not Ready | Probe paths, port and process startup, owned Pod logs. |
| No EndpointSlice targets | Service selector, named target port, Pod readiness and namespace. |
| Probe DNS/network timeout | Cluster DNS, service names, existing network policies and allowed lab scope. Do not add broad allow-all bypasses. |
| Wrong HTTP code or invalid trace | Compare independent probe contract with routes/validator; do not weaken the expected tests. |
| Receipts unmatched | Trace/event ID, Pod UID, log bounds, stdout parsing or stale run; gather a fresh probe after fixing the cause. |
| Recovery check fails | Check actual Pod/Deployment UID changes, timestamps and new probe; start a fresh approved baseline if needed. |

## 13. Handoff

Keep Falcon and Lindworm, their service accounts, and Services running. Delete only the Gate 02 temporary probe once evidence is secured. Do not delete Gate 01 namespaces, Kong or Gatekeeper. The next Gate adds runtime OPA to a known working application surface.

Official references: [Kubernetes Services](https://kubernetes.io/docs/concepts/services-networking/service/), [Pod lifecycle](https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/), [Security context](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/).

## 14. Jira work breakdown

All six stories are children of [KONG-3](https://theowaf.atlassian.net/browse/KONG-3). Complete each against its acceptance criteria; an artifact delivered by the instructor does not mark the student's lab complete.

| Story | Deliverable |
|---|---|
| [KONG-19](https://theowaf.atlassian.net/browse/KONG-19) | Shared API, tested and reviewed image |
| [KONG-20](https://theowaf.atlassian.net/browse/KONG-20) | Hardened internal deployments |
| [KONG-21](https://theowaf.atlassian.net/browse/KONG-21) | Operational probe and correlated receipts |
| [KONG-22](https://theowaf.atlassian.net/browse/KONG-22) | Controlled recovery |
| [KONG-23](https://theowaf.atlassian.net/browse/KONG-23) | Checker and acceptance evidence |
| [KONG-24](https://theowaf.atlassian.net/browse/KONG-24) | SpeechOPS and handoff |
