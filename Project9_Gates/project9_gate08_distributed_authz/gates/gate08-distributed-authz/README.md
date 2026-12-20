# Project 9 — Gate 08: Distributed Authorization

**Two Kingdoms, One Law** · [Epic KONG-9](https://theowaf.atlassian.net/browse/KONG-9)  
Daneel Center of Cloud, AI & DevOps · Kubernetes Security Engineering  
Prerequisite: instructor-accepted Gate 07 final and cleanup.  
Estimated time: 3–4 hours, excluding repair and image build.  
**Lab only: the resilience exercise deliberately stops OPA. Do not perform it in a shared or production cluster.**

## 1. Why distributed authorization?

The previous gate built the lock. Now the lock has to ask a real security officer for a real decision. The officer lives in a different Kubernetes namespace, while the application that actually executes the request lives in yet another namespace.

Distributed systems fail for ordinary reasons: a Pod is replaced, DNS fails, a certificate expires, an endpoint is overloaded, or a response arrives late. The central security question is therefore not simply, "Can the user access Falcon?" It is, "What happens when the system cannot determine whether the user can access Falcon?"

**Inability to authorize is not permission.** OPA is still the decision point; the Python PEP enforces the result. An AI model, agent, or natural-language instruction has no authority to change the decision.

## 2. Architecture at this gate

```mermaid
flowchart LR
    C[Kong; existing isolated lab] -. Gate 09 .-> P[Locked PEP:8080]
    J[One-shot Gate 08 probe in ops] -->|Fixed test identity| E[Same PEP enforcement function]
    E -->|HTTPS POST, bearer token| S[OPA Service:8181]
    S --> O1[OPA replica 1]
    S --> O2[OPA replica 2]
    O1 --> R[Atomic allow + revision + trace]
    O2 --> R
    R --> E
    E -->|Only explicit allow| F[Falcon:12000]
    E -->|Only explicit allow| L[Lindworm:3653]
    E --> V[Correlated policy events]
    F --> B[Independent execution receipts]
    L --> B
    B --> X[Read-only evidence validator]
    V --> X
```

The permanent PEP is upgraded to the real HTTPX adapters and reviewed release configuration, but the external identity boundary is **locked**. It rejects all operations, even forged Kong headers. No public Service or new Kong routes. The one-shot probe calls the same enforcement code inside its own process, using fixed classroom identities; it never listens for HTTP connections. It has its own separately built probe image. Do not deploy that image as an API, Service or Deployment. Gate 09 introduces verified gateway identity; Gate 10 prevents bypass through the network. Access to both test runner and scoped OPA credential is privileged lab access.

| Workload | Namespace | What changes |
|---|---|---|
| policy-enforcement-point | ops | Upgrade exact existing Deployment; remains locked |
| pep-service:8080 / pep-sa | ops | Unchanged |
| pep-decision-client | ops | Immutable Secret: decision-client token and approved CA certificate only |
| opa-runtime | policy-system | Same Deployment, new immutable content-addressed policy ConfigMap |
| opa-runtime-service:8181 | policy-system | Same private HTTPS Service |
| gate08-authz-baseline / outage / recovery | ops | Short-lived Pods, one tokenless SA, no listener |
| falcon-service:12000 / lindworm-service:3653 | falcon / lindworm | Unchanged |

OPA's TLS certificate and existing high-entropy decision-client token are retained. The token is an application-to-PDP credential, **not** an authenticated end-user identity. OPA HTTPS validates the pinned CA and the Service DNS hostname. Backend traffic still uses private HTTP, as established by Gate 02. Do not present it as end-to-end encryption or isolation; a production system needs authenticated backend transport and replay/idempotency controls.

There is a planned downtime during the OPA Recreate release and during the explicit outage exercise. No Terraform or networking changes.

## 3. Why return a decision envelope?

Gate 06 had a Boolean decision endpoint and a separate revision endpoint. In a distributed system, two consecutive requests could land on different replicas or cross a policy update.

We add a narrowly authorized OPA document:

```text
POST /v1/data/kingdoms/authz/decision
```

OPA evaluates the existing business rule and release revision in the same query. It echoes the PEP-generated trace identifier:

```json
{
  "result": {
    "allow": true,
    "revision": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "trace_id": "813ccbc0-9cdc-4ef4-9ea4-ffca0d038fb2"
  }
}
```

The sample digest is illustrative, never a deployment pin. Gate 08 generates its own release hash; the underlying Gate 06 IAM v3 document and original Rego rules remain unchanged. The old API rules remain intact; one exact authenticated POST permission is added. No policy management, arbitrary data or diagnostics access is granted.

The PEP verifies HTTPS, HTTP 200, exact schema, strict Boolean (not the string "true" or number 1), revision equality and trace equality, then adapts the response to the existing Gate 07 interface. A mismatching revision yields 503 even when the returned allow flag is true. A revision is part of an authenticated response from a controlled immutable release, not a cryptographic signature on each decision or proof against a compromised PDP. Cluster-admin or PDP compromise is outside this guarantee. Independent deployment/release checks and per-replica samples establish additional evidence.

## 4. Failure handling

| Scenario | Result | Backend invocation |
|---|---|---:|
| Explicit allow, correct release, valid receipt | 200 | 1 |
| Explicit deny, correct release | 403 | 0 |
| OPA DNS/connection/TLS failure, timeout | 503 | 0 |
| OPA non-200, redirect, undefined or malformed result | 503 | 0 |
| Wrong revision / trace or oversized result | 503 | 0 |
| Backend error or mismatched receipt after allow | 502 | 1 attempt |
| Backend timeout after allow | 504 | 1 attempt |

Connections are reused via two HTTPX clients, no environment proxies, redirects, automatic retries or cached policy decisions. A total authorization deadline is 2 seconds and the backend deadline is 3 seconds, with shorter connection/pool deadlines. The response is size-limited to 8 KiB. Request path and service destination come from the fixed route registry; the caller supplies no arbitrary destination or method. Retrying a timed-out mutation can duplicate execution. This gate reports an unknown outcome rather than guessing.

## 5. Prerequisites and preparation

- Accepted Gate 07 final evidence, Gate 01–07 local configs, evidence, release files, Gate 04 local token and CA. Preserve all previous evidence and release directories.
- Existing isolated GKE lab with both synthetic backends, correct namespaces, OPA two replicas, PEP locked and private. Clean up Gate 07 temporary Pod and SA first.
- Existing registry and build permissions; approved base digest and node architecture. Prior OPA v1 pinned CLI version, Python 3.12, OpenSSL, kubectl, gcloud, Docker and buildx. Optional k6.
- Explicit instructor approval of the release, outage and restore procedure; no other workloads depend on this runtime. Stop if common dependencies, external traffic, a service mesh, GitOps auto-reconciliation or HPA would interfere.
- Scoped permissions to inspect prior resources and logs, create one immutable ConfigMap and Secret, patch the exact two Deployments, create/delete the four probe objects, scale only the approved OPA Deployment, and use per-Pod port-forward. No PEP Kubernetes API privilege. Do not loosen Gatekeeper or NetworkPolicies to make tests pass. If scoped permissions are missing, ask the instructor.

Extract this archive into the existing Project9_OPA_Runtime root. No Gate 01–07 files are overwritten.

```bash
cd Project9_OPA_Runtime
umask 077
source .venv/bin/activate
# If there is no prior .venv, create it with python3 -m venv .venv.
python -m pip install -r apps/pep/gate08-requirements.txt
python -m pip check
python -m unittest discover -s tests/unit -p 'test_gate08_*.py' -v
kubectl config current-context
gcloud config get-value project
opa version
```

The local Python tests use HTTPX MockTransport for controlled error responses, plus a real temporary loopback TLS service for CA/hostname verification. They do not replace the real Rego and Kubernetes checks. Tests against generated fixtures never run in the locked runtime image.

## 6. Build two images and configure

Use an approved version/digest and registry. From project root:

```bash
CTX='REPLACE_APPROVED_CONTEXT'
BASE_IMAGE='REPLACE_APPROVED_PYTHON_3_12_SLIM_IMAGE_AT_SHA256'
RUNTIME_TAG='REPLACE_REGISTRY_PATH/pep:gate08-runtime-reviewed'
PROBE_TAG='REPLACE_REGISTRY_PATH/pep-probe:gate08-reviewed'
docker build --build-arg PYTHON_BASE_IMAGE="$BASE_IMAGE" -f apps/pep/Dockerfile.gate08 --target runtime -t "$RUNTIME_TAG" .
docker build --build-arg PYTHON_BASE_IMAGE="$BASE_IMAGE" -f apps/pep/Dockerfile.gate08 --target probe -t "$PROBE_TAG" .
docker push "$RUNTIME_TAG"
docker push "$PROBE_TAG"
docker buildx imagetools inspect "$RUNTIME_TAG"
docker buildx imagetools inspect "$PROBE_TAG"
PYTHONPATH=gates/gate08-distributed-authz python -c 'from common8 import source8; print(source8())'
```

Record both immutable registry digests. Review dependencies and base image, scan both images, confirm provenance and platform compatibility. Confirm runtime target does not contain gate08/live_probe.py. A source SHA-256 is a local content binding, not an attestation of image provenance.

```bash
mkdir -p build
cp requirements/gate08-config.example.yaml build/gate08-config.local.yaml
```

Edit the JSON-compatible YAML: actual accepted Gate 07 final run ID and approval ref, distinct runtime and probe immutable image refs, exact source SHA and real image/policy/isolation/outage review reference. Never insert dummy approvals.

## 7. Render and preflight

```bash
python gates/gate08-distributed-authz/render.py
python gates/gate08-distributed-authz/validate.py --phase preflight
```

The renderer verifies the full prior release/evidence chain, constructs a new content-addressed release, executes the approved OPA CLI strict compile, Gate 06 matrix and additional envelope/API policy tests. It writes seven non-secret Kubernetes manifests and plan.json under build/gate08; the OPA ConfigMap contains the previous token hash (not the plaintext token). Do not share generated release/config files. Preflight validates cluster, namespace, PEP/backend/OPA identities, reviewed images and unused resource names.

Stop unless the automated report passes and the instructor accepts it. Record the actual ID:

```bash
PRE='REPLACE_ACCEPTED_PREFLIGHT_RUN_ID'
D='build/gate08'
# Review every rendered object and plan before touching the cluster.
kubectl --context "$CTX" create --dry-run=server -f "$D/opa-config.yaml"
kubectl --context "$CTX" apply --dry-run=server -f "$D/opa-deployment.yaml"
kubectl --context "$CTX" apply --dry-run=server -f "$D/pep-deployment.yaml"
kubectl --context "$CTX" create --dry-run=server -f "$D/probe-sa.yaml"
```

If the server rejects an object, stop. Never weaken an admission policy in response.

## 8. Create the credential and upgrade

The Secret is deliberately not written into a YAML file. Use the exact approved local token and CA paths configured previously. Example assumes Gate 04 defaults; adjust only to the approved paths. The JSON is passed through a private pipe, not printed, saved to a file, or pasted into Jira. Never enable shell tracing.

```bash
set -o pipefail
LAB_ID='REPLACE_APPROVED_LAB_ID'
TOKEN_FILE='build/gate04/decision-client.token'
CA_FILE='build/gate04-ca.pem'
kubectl --context "$CTX" -n ops create secret generic pep-decision-client \
  --from-file=token="$TOKEN_FILE" --from-file=ca.crt="$CA_FILE" \
  --dry-run=client -o json |
LAB_ID="$LAB_ID" python -c 'import json,os,sys; s=json.load(sys.stdin); s["immutable"]=True; s["metadata"]["namespace"]="ops"; s["metadata"]["labels"]={"daneel.lab/id":os.environ["LAB_ID"]}; json.dump(s,sys.stdout)' |
kubectl --context "$CTX" create -f -
```

Stop on any error, or if an existing Secret conflicts. The validator checks the exact Secret bytes internally without printing them.

Apply only the reviewed resources. Sequence these commands and stop if any fails:

```bash
kubectl --context "$CTX" create -f "$D/opa-config.yaml" &&
kubectl --context "$CTX" apply -f "$D/opa-deployment.yaml" &&
kubectl --context "$CTX" -n policy-system rollout status deployment/opa-runtime --timeout=180s &&
kubectl --context "$CTX" apply -f "$D/pep-deployment.yaml" &&
kubectl --context "$CTX" -n ops rollout status deployment/policy-enforcement-point --timeout=180s &&
kubectl --context "$CTX" create -f "$D/probe-sa.yaml"
```

The PEP runtime has no token mounted for the Kubernetes API. The decision secret is a narrowly scoped read-only mount. The container remains non-root and read-only filesystem, drops all capabilities and has no privileged listener. Verify readiness; operation access is still disabled.

## 9. Baseline: real OPA, real backends

```bash
kubectl --context "$CTX" create --dry-run=server -f "$D/baseline.yaml"
kubectl --context "$CTX" create -f "$D/baseline.yaml"
kubectl --context "$CTX" -n ops wait --for=jsonpath='{.status.phase}'=Succeeded pod/gate08-authz-baseline --timeout=180s
python gates/gate08-distributed-authz/validate.py --phase baseline --previous-run "$PRE"
```

The one-shot probe verifies the locked PEP Service readiness and rejects a forged identity, then invokes the actual shared enforcement function through real HTTPX adapters. It runs 4 principals × 2 resources × 5 operations = 40 requests. Expected: 18 permitted and 22 denied. All changes are simulated in Falcon/Lindworm. Validator checks the exact authenticated decision/revision/trace on both OPA replicas separately, compares real backend receipts in the stable Pod logs and requires zero matching backend receipts for every denied trace. This is not a production load benchmark or proof of network isolation. Retain the completed probe Pod and logs for both later phases.

```bash
BASE='REPLACE_ACCEPTED_BASELINE_RUN_ID'
```

## 10. Controlled OPA outage (instructor-approved only)

Why do we deliberately stop a service? To show we have a security control even when infrastructure fails. This step intentionally stops **both** replicas and makes distributed decisions unavailable.

Do not proceed without an exclusive change window, independent approval of the exact Deployment identity, no dependent workloads and a recovery operator. Confirm the approved context, project, two replicas, and the matching baseline evidence. Keep an independent terminal ready to restore OPA. The shell trap below attempts recovery even if a command fails; it cannot guarantee restoration if the terminal or control plane is lost.

Run this as one Bash subshell, after reviewing all commands:

```bash
(
  set -euo pipefail
  test "$(kubectl config current-context)" = "$CTX"
  kubectl --context "$CTX" -n policy-system rollout status deployment/opa-runtime --timeout=60s
  repair() {
    kubectl --context "$CTX" -n policy-system scale deployment/opa-runtime --replicas=2
    kubectl --context "$CTX" -n policy-system rollout status deployment/opa-runtime --timeout=180s
  }
  trap repair EXIT
  kubectl --context "$CTX" -n policy-system scale deployment/opa-runtime --current-replicas=2 --replicas=0
  # Wait until all OPA Pods and EndpointSlice entries are gone.
  for i in $(seq 1 60); do
    PODS="$(kubectl --context "$CTX" -n policy-system get pods -l app.kubernetes.io/name=opa-runtime,daneel.lab/id="$LAB_ID" -o json)"
    SLICES="$(kubectl --context "$CTX" -n policy-system get endpointslices -l kubernetes.io/service-name=opa-runtime-service -o json)"
    if printf '%s\n%s\n' "$PODS" "$SLICES" | python -c 'import json,sys; d=json.JSONDecoder(); t=sys.stdin.read(); p,i=d.raw_decode(t); s=json.loads(t[i:]); sys.exit(bool(p["items"] or any(x.get("endpoints") for x in s["items"])))'; then
      break
    fi
    test "$i" -lt 60
    sleep 2
  done
  kubectl --context "$CTX" create -f "$D/outage.yaml"
  kubectl --context "$CTX" -n ops wait --for=jsonpath='{.status.phase}'=Succeeded pod/gate08-authz-outage --timeout=180s
  python gates/gate08-distributed-authz/validate.py --phase outage --previous-run "$BASE"
)
```

If validation passes, record the outage run ID. Expected four previously permitted read requests now return 503 with no dispatch and no matching backend receipts, and the validator proves the reviewed Deployment is scaled to zero with no Pods or endpoints. On shell exit the trap restores OPA to two replicas. If anything fails, stop and restore manually:

```bash
kubectl --context "$CTX" -n policy-system scale deployment/opa-runtime --replicas=2
kubectl --context "$CTX" -n policy-system rollout status deployment/opa-runtime --timeout=180s
```

Do not claim a pass if an outage test failed, no endpoint evidence was captured, the shell trap failed or the operator lost track of ownership. Preserve evidence and seek instructor-approved recovery. Do not automatically revert IAM to an older entitlement snapshot.

## 11. Recovery and final evidence

```bash
OUTAGE='REPLACE_ACCEPTED_OUTAGE_RUN_ID'
kubectl --context "$CTX" -n policy-system rollout status deployment/opa-runtime --timeout=180s
kubectl --context "$CTX" create -f "$D/recovery.yaml"
kubectl --context "$CTX" -n ops wait --for=jsonpath='{.status.phase}'=Succeeded pod/gate08-authz-recovery --timeout=180s
python gates/gate08-distributed-authz/validate.py --phase final --previous-run "$OUTAGE"
```

Expected cumulative 48 distributed requests: 22 successful (18 baseline + 4 recovered), 22 denied, 4 indeterminate. Exactly 22 matching independent backend execution receipts. No matching execution receipt on any of the 26 denied/indeterminate traces. Final validates continuity of all prior PASS reports, new Ready OPA Pods, the exact restored Gate 08 policy revision, unchanged backend/PEP identities and fresh probe logs. Per-replica checks add direct OPA read decisions only, not backend executions. Each probe also sends a locked PEP readiness and spoof check; those do not count toward the 48 matrix.

The evidence report has JSON, Markdown, JUnit, sanitized event records and SHA-256 manifests. Hashes detect accidental changes, not malicious rewriting. Correlation against captured non-truncated backend logs proves these specific test traces, not arbitrary accesses or traffic through other routes. Manual approval required.

## 12. Optional bounded k6 smoke

This intentionally tests the **locked** actual HTTP API, not synthetic user authorization under load. Only with instructor approval, use the approved context and an unused local port:

```bash
kubectl --context "$CTX" -n ops port-forward --address 127.0.0.1 svc/pep-service 18080:8080
```

In another terminal:

```bash
k6 run tests/load/gate08_locked_smoke.js
```

1 virtual user × 10 iterations, 20 requests, no real credentials or mutation. Ready=true/process available with accepting_operations=false; spoofed read requests yield 503. Expected k6 HTTP failure rate may include the intentional 503 responses; use the declared custom checks, not an ordinary 2xx availability metric. Neither a capacity claim nor a replacement for the distributed probe. Stop port-forward afterward. Real authenticated end-to-end load testing belongs after Gates 09 and 10.

## 13. Questions to consider

- If request A reads policy revision X and request B receives a decision from revision Y, which did the request actually use?
- If a backend takes 30 seconds, should a client retry POST automatically?
- If OPA is healthy but its policy returns an undefined result, what should happen?
- Why does the readiness endpoint stay healthy during an OPA outage?
- How could you add an independent advisory agent that detects increasing indeterminate decisions without issuing policy changes?
- What needs to change for protected business data and real mutation APIs?

Complete [SpeechOPS](SPEECHOPS.md), [Jira stories](JIRA_STORIES.md), and [cleanup](cleanup.md). The included CSV contains story drafts; map its fields to Jira Stories, verify the Parent KONG-9 mapping (or link them to the existing epic manually), preview before import, and avoid duplicates. Gate 09 must establish trusted gateway identity; Gate 10 must prove network isolation.

References:
- OPA integration and REST API: https://www.openpolicyagent.org/docs/integration and https://www.openpolicyagent.org/docs/rest-api
- HTTPX clients/SSL/timeouts: https://www.python-httpx.org/advanced/clients/ and https://www.python-httpx.org/advanced/ssl/ and https://www.python-httpx.org/advanced/timeouts/
- k6 scenarios: https://grafana.com/docs/k6/latest/using-k6/scenarios/
