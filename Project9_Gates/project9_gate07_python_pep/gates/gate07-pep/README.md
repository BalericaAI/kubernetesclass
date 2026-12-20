# Project 9 — Gate 07: Python Policy Enforcement Point (PEP)

**Two Kingdoms, One Law** · [Epic KONG-8](https://theowaf.atlassian.net/browse/KONG-8)  
Daneel Center of Cloud, AI & DevOps · Kubernetes Security Engineering  
**Prerequisite:** instructor-accepted Gate 06 restored IAM v3 and completed probe cleanup.  
**Estimated time:** 2–3 hours (excluding prerequisite repair).

## 1. What problem are we solving?

Kong establishes who is trying to use an API. OPA determines whether that person is allowed to perform an operation. But who actually stops the operation from taking place?

Imagine a bank's security officer says, "This person is not authorized to enter the vault." If the door opens anyway, the decision was useless. The PEP is the lock that acts on that decision.

- **Authentication:** Who are you? Kong.
- **Authorization decision (PDP):** May you perform this operation on this resource? OPA.
- **Enforcement (PEP):** Will the application actually execute it? Python.
- **Evidence:** Can we prove what happened? Structured, correlated events.

Kong has its own enforcement features; we introduce a separate Python PEP here to teach reusable application-specific policy enforcement, bounded execution, and evidence. Kubernetes RBAC governs Kubernetes API permissions; it does not decide whether HK-47 may write to Falcon.

The PEP does not replace OPA, implement a second role table, or ask an LLM for permission. Pydantic validates contracts; deterministic code makes the enforcement invariant explicit. This is the foundation that later agents must respect.

## 2. Architecture and scope

```mermaid
flowchart TD
    A[Authenticated caller] --> K[Kong]
    K -. Gate 09 trusted identity .-> P[Python PEP in ops]
    P --> V[Validate identity, method, route and schema]
    V -->|Invalid or untrusted| X[Reject; no backend invocation]
    V -->|Verified| D[Decision client]
    D -. Gate 08 transport .-> O[OPA PDP in policy-system]
    O -. Explicit Boolean and verified revision .-> E{Permit?}
    E -->|False| F[403 Denied]
    E -->|Unavailable or invalid| G[503 No execution]
    E -->|True| B[One fixed backend dispatch]
    B -. Gate 08 transport .-> H[Falcon or Lindworm]
    P --> L[Correlated evidence]
```

**Gate 07 today:** the application and its actual enforcement function are tested via FastAPI with isolated identity, PDP and backend test doubles. Deploy one locked PEP with a private ClusterIP in the original ops namespace. Its real runtime identity resolver never establishes a trusted identity and no real PDP/backend transport is installed. It cannot be activated by a header, environment toggle, or ConfigMap. The readiness endpoint reports that the process is available, but `accepting_operations: false`. Any otherwise valid operation gets 503 and no dispatch.

**Gate 08:** wire authenticated private OPA requests and fixed backend HTTP transports, with bounded timeouts, certificate validation and policy revision provenance. **Gate 09:** verify Kong identity provenance and route approved traffic through the PEP; **Gate 10:** enforce network isolation and prove bypass resistance. Do not expose any intermediate lab to untrusted callers. Existing Gate 03 paths do not become protected by deploying another Service.

| Component | Namespace | Type |
|---|---|---|
| policy-enforcement-point | ops | One-replica Deployment |
| pep-sa | ops | Tokenless ServiceAccount, no new RBAC permissions |
| pep-service:8080 | ops | ClusterIP |
| opa-runtime-service:8181 | policy-system | Existing private PDP, unchanged |
| gate07-pep-probe | security-testing | Temporary Pod and tokenless SA |

There is no new public IP, Secret, Ingress, OPA rollout, persistent volume or Vertex usage. A ClusterIP alone does not enforce access isolation. Maintain the existing private classroom boundary and inspect other routing mechanisms manually.

## 3. Decision contract

The ten approved route entries live in `requirements/routes.json`. Falcon and Lindworm each offer GET read/status, POST write/restart, DELETE delete. The latter is always denied by the Gate 06 policy. The table maps edge paths such as `/falcon/read` to an exact existing backend Service, port and operation path. No caller specifies a URL, IAM role, resource outside this registry, query or body.

An authorized test fixture returns a verified principal and consumer identifier. The PEP generates its own trace UUID, constructs the exact Gate 06 six-field input and passes it to the decision adapter:

```json
{
  "schema_version": "1",
  "trace_id": "813ccbc0-9cdc-4ef4-9ea4-ffca0d038fb2",
  "principal": "chopper",
  "resource": "lindworm",
  "operation": "read",
  "method": "GET"
}
```

This input contains no role. Roles come from Gate 06 IAM data. The adapter must return HTTP 200, a strictly parsed JSON response of exactly `{"result": true}` or `{"result": false}` and independently verified matching revision metadata. The Boolean itself contains no proof of revision; do not treat the configured expected revision as an observed revision. Gate 08 must establish that trust before activation. If OPA is unresponsive, undefined (e.g. missing result), malformed or revision is unverified, treat it as unavailable. OPA Data API reference: https://www.openpolicyagent.org/docs/rest-api#data-api

| Result | PEP response | Backend calls |
|---|---|---:|
| Unknown path / wrong method / invalid request | 404 / 405 / 400 | 0 |
| Identity boundary unavailable | 503 | 0 |
| Explicit false | 403 | 0 |
| Timeout, exception, invalid result, revision mismatch | 503 | 0 |
| Explicit true + verified revision | 200 if receipt validated | 1 |
| Allowed request, backend fails or invalid receipt | 502 | 1 attempt, outcome unknown |
| Allowed request, backend times out | 504 | 1 attempt, outcome unknown |

The PEP verifies that any returned backend receipt matches trace, resource, operation, schema and simulated effect. Never retry an ambiguous execution automatically: a timeout does not prove that a write failed to occur. The current backends are deliberately simulated. A real system requires idempotency, compensating controls and independent execution evidence.

## 4. Prerequisites and initial local test

- Original approved GKE context, project, namespaces and Gate 01–06 evidence, configs, release files, Gate 04 credential/CA and approved OPA CLI; the validator rechecks that chain locally (no OPA credential is mounted in PEP).
- Restored IAM v3, two ready OPA replicas, immutable release and instructor acceptance. Gate 06 probe objects removed; prior release and evidence retained.
- Python 3.12, approved package source, Docker/buildx, kubectl, gcloud, existing approved image registry and pull permissions. Match the approved GKE node architecture.
- Reviewed, scoped deploy permissions for the specific five new objects and inspection of previous runtime, EndpointSlices, Pods and logs. Do not give the PEP cluster-admin or relax Gatekeeper.
- Work only in a disposable isolated GKE lab, without real customer data.

Extract the ZIP into the existing project root. It adds files without overwriting any Gate 01–06 files.

```bash
cd Project9_OPA_Runtime
git status --short
umask 077
# Reuse the class venv if present.
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r apps/pep/requirements-test.txt
python -m pip check
python -m unittest discover -s tests/unit -p 'test_gate07_*.py' -v
```

Expect 19 test methods, including the 40-case independently specified Gate 06 baseline matrix: 18 permits, each exactly one backend-spy invocation; 22 denials, zero invocations. Additional tests deny malformed requests, mock policy outages, forged identity, revision mismatches and invalid receipts. The loopback HTTP probe also tests the locked entrypoint. These are local results, not a live GKE compliance claim. The application test doubles are never packaged inside the runtime image.

## 5. Build and review the immutable image

```bash
kubectl config current-context
gcloud config get-value project
CTX='REPLACE_APPROVED_CONTEXT'
BASE_IMAGE='REPLACE_REVIEWED_PYTHON_3_12_SLIM_IMAGE_AT_SHA256_DIGEST'
TAG='REPLACE_APPROVED_REGISTRY_PATH/pep:gate07-reviewed-revision'
docker build --build-arg PYTHON_BASE_IMAGE="$BASE_IMAGE" \
  -f apps/pep/Dockerfile -t "$TAG" .
docker push "$TAG"
docker buildx imagetools inspect "$TAG"
PYTHONPATH=gates/gate07-pep python -c 'from gate07_common import source_digest; print(source_digest())'
```

Build from the project root, not apps/pep. Use an approved registry auth method, pinned base and dependencies; review the SBOM, vulnerability findings, architecture compatibility, provenance and actual image digest. The source hash binds the reviewed local inputs; it does not independently attest that the registry image was built from those inputs. Record the build and review reference. The Dockerfile-specific ignore list excludes secrets, evidence, the rest of the repo and test doubles.

```bash
mkdir -p build
cp requirements/gate07-config.example.yaml build/gate07-config.local.yaml
```

Fill in the JSON-compatible YAML without committing the local file:

- gate06_run_id: exact accepted final restored run directory.
- gate06_acceptance_ref: instructor approval.
- pep_image: actual immutable registry reference ending in @sha256 and the 64-digit digest.
- pep_source_sha256: computed local SHA-256.
- pep_review_ref: real source/image, dependency and isolation review reference.

## 6. Preflight and create

```bash
python gates/gate07-pep/validate.py --phase preflight
```

Stop if anything fails or is inconclusive. Record the PASS directory name and have the instructor independently review the image, exposure, permissions and evidence. Manual review is still required.

```bash
PRE='REPLACE_ACCEPTED_PREFLIGHT_RUN_ID'
python gates/gate07-pep/render.py
D='build/gate07/manifests'
# Review all five files and the plan. Confirm kubectl context is approved.
for f in pep-sa.yaml pep-deployment.yaml pep-service.yaml gate07-probe-sa.yaml gate07-probe.yaml; do
  kubectl --context "$CTX" create --dry-run=server -f "$D/$f" || break
done
```

If any admission check fails, stop; never bypass policies. Once all pass and the instructor approves, create the permanent objects in order (fail fast):

```bash
kubectl --context "$CTX" create -f "$D/pep-sa.yaml" &&
kubectl --context "$CTX" create -f "$D/pep-deployment.yaml" &&
kubectl --context "$CTX" create -f "$D/pep-service.yaml"
```

```bash
kubectl --context "$CTX" -n ops rollout status deployment/policy-enforcement-point --timeout=180s
kubectl --context "$CTX" -n ops get pods,svc
kubectl --context "$CTX" -n ops get endpointslices -l kubernetes.io/service-name=pep-service
```

The PEP should be Ready with the expected digest and one Ready endpoint. It is not accepting operations. If a NetworkPolicy blocks the temporary probe, inspect and ask the instructor for a narrow reviewed test exception if appropriate. Do not disable isolation.

## 7. Probe the real locked Service

```bash
kubectl --context "$CTX" create -f "$D/gate07-probe-sa.yaml" &&
kubectl --context "$CTX" create -f "$D/gate07-probe.yaml"
kubectl --context "$CTX" -n security-testing wait --for=jsonpath='{.status.phase}'=Succeeded pod/gate07-pep-probe --timeout=120s
kubectl --context "$CTX" -n security-testing logs gate07-pep-probe
python gates/gate07-pep/validate.py --phase final --preflight-run "$PRE"
```

The independent probe exercises 32 HTTP requests through the actual private Service: 2 health/readiness, 20 valid operation requests (each with no identity and forged identity), and 10 malformed or unsupported requests. Expected: 30 trace-correlated rejections and two healthy responses. The final validator matches the probe records with PEP logs, confirms no authorization or execution event for the tested traces in the captured PEP log window, and verifies the same runtime object and Pod identities. This does not independently prove that other routes or workloads cannot access the backends; the later gates must prove that.

Evidence output contains gate-results.json, gate-report.md, run-metadata.json, sanitized-events.jsonl, junit.xml and sha256-manifest.txt, in the configured private evidence directory. Hashes help detect accidental changes, not malicious rewriting; trusted external storage/signatures are future work. Do not attach secrets, raw config or unredacted logs to Jira.

## 8. Explain and extend

1. Why is a valid API key not enough to authorize an operation?
2. Why is a 503 different from a 403? Why would returning 200 on an OPA timeout be dangerous?
3. Why must the fixed destination map be controlled by the deployment, not by the caller?
4. How could a PEP provide useful audit evidence for a regulated company?
5. Propose a third resource and operations. Describe required changes to route registry, schema, policies, IAM and tests before any deployment.
6. Propose an AI agent that consumes decision telemetry to suggest least-privilege changes without making live authorization decisions.

Complete [SpeechOPS](SPEECHOPS.md). Obtain instructor approval, then follow [cleanup](cleanup.md).

## 9. Jira stories and definition of done

| Story | Deliverable |
|---|---|
| [KONG-49](https://theowaf.atlassian.net/browse/KONG-49) | Fixed route and request contracts |
| [KONG-50](https://theowaf.atlassian.net/browse/KONG-50) | Strict identity and PDP boundary |
| [KONG-51](https://theowaf.atlassian.net/browse/KONG-51) | Deterministic enforcement and receipts |
| [KONG-52](https://theowaf.atlassian.net/browse/KONG-52) | Independent ASGI test matrix |
| [KONG-53](https://theowaf.atlassian.net/browse/KONG-53) | Private, locked PEP deployment and probe |
| [KONG-54](https://theowaf.atlassian.net/browse/KONG-54) | Evidence and SpeechOPS |

Done means accepted Gate 06 revision, local tests passed, reviewed image and source, approved preflight, live final PASS, 32 HTTP results and 30 matched rejection traces, independent review and student demonstration. A locally passing test suite is not sufficient. Do not mark Jira Done in advance.
