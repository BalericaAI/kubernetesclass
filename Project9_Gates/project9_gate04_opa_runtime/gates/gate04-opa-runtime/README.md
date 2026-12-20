# Gate 04 — OPA Runtime
## Two Kingdoms, One Law · KONG-5

**Daneel Center of Cloud, AI & DevOps — Kubernetes Security Engineering**

[Architecture](../../architecture.md) · [Threat model](../../threat-model.md) · [Directory specification](../../directory.md) · [Jira KONG-5](https://theowaf.atlassian.net/browse/KONG-5)

## 1. Mission: create the common law

In Gate 03 Kong recognized three visitors. That did not mean they were entitled to enter both kingdoms or perform every action.

Imagine a bank. Authentication checks a person's badge. A policy decision determines whether that person may enter the vault. Enforcement is the actual lock that refuses to open when the policy says no.

**Open Policy Agent (OPA)** is the decision maker, or Policy Decision Point (PDP). It evaluates inputs against declarative Rego policy and trusted data, then returns a result. OPA does not automatically intercept a user's request or perform an operation. The future Python Policy Enforcement Point (PEP) is the component that will implement the decision.

Gate 04 deploys OPA as a separate, private Kubernetes service. We start with a law that denies everything. Gate 05 will introduce legitimate grants, Gate 06 will externalize IAM data, and Gates 07–09 build and connect enforcement. No AI model makes the decision.

### Gatekeeper versus runtime OPA

| Gatekeeper (Project 8) | Standalone OPA (Gate 04) |
|---|---|
| Governs Kubernetes object admission and audit according to constraints | Evaluates application policy on request |
| E.g., reject an unsafe Deployment specification | E.g., decide whether Chewbacca may write to Falcon |
| Kubernetes admission webhook/constraints | HTTPS decision API |
| Not the application's operation authorization point | Not a Kubernetes admission webhook in this deployment |

Do not reinstall or modify Gatekeeper. Both solve different problems. OPA is not a network firewall or an autonomous enforcement agent.

## 2. Architecture

```mermaid
flowchart LR
  T["Authorized lab test client"]
  S["opa-runtime-service<br/>ClusterIP · HTTPS 8181"]
  P1["OPA replica 1<br/>Policy decision point"]
  P2["OPA replica 2<br/>Policy decision point"]
  CM["Immutable ConfigMap<br/>one reviewed policy + data revision"]
  TLS["TLS Secret<br/>server certificate and key"]
  T -->|"validated TLS + bearer token"| S
  S --> P1
  S --> P2
  CM --> P1
  CM --> P2
  TLS --> P1
  TLS --> P2
  P1 -->|"HTTP 200 result:false"| T
  P2 -->|"HTTP 200 result:false"| T
```

| Component | Namespace | Name |
|---|---|---|
| OPA Deployment | policy-system | opa-runtime |
| OPA Service | policy-system | opa-runtime-service:8181 |
| OPA ServiceAccount | policy-system | opa-runtime-sa |
| Policy ConfigMap | policy-system | opa-policy-<revision prefix> |
| TLS Secret | policy-system | opa-runtime-tls |
| Temporary Service probe | security-testing | gate04-opa-service-probe |

Two replicas are chosen for the introductory lab. Soft pod anti-affinity encourages different nodes but does not guarantee failure-domain diversity. A controlled single-Pod replacement demonstrates reconciliation, not production availability or zero downtime.

OPA is **not** yet connected to Kong or either kingdom. The Gate 03 isolated authentication-only routes remain provisional and must be removed at Gate 09. Keep them private under the approved scope; don't claim a direct backend request is denied merely because OPA returns false.

## 3. Two different policies

### 3.1 Business policy

`policies/rego/authz.rego`

```rego
package kingdoms.authz

import rego.v1

default allow := false
```

For every identity, resource and operation including Chewbacca/Falcon/read, the business decision is false. There are no exceptions yet. This is intentionally the Gate 04 bootstrap, not the Gate 05 authorization matrix.

### 3.2 OPA's own API policy

`policies/rego/api_authz.rego` — package `system.authz`.

OPA is a server. Exposing TCP 8181 exposes APIs that can query, retrieve or mutate policy/data unless protected. Kubernetes NetworkPolicy cannot distinguish HTTP methods or individual paths. We enable both `--authentication=token` and `--authorization=basic`, and default-deny the OPA HTTP API.

| Method and path | Authentication | Expected |
|---|---|---|
| GET /health | None | 200, health only |
| POST /v1/data/kingdoms/authz/allow | Valid decision token | 200, explicit Boolean false |
| GET /v1/data/release/revision | Valid decision token | 200, exact revision string |
| Protected path with missing or invalid token | None/invalid | 401 |
| All other paths/methods, including management, query/compile, root data and metrics | Even with valid decision token | 401 |

No anonymous decision access, admin/root token or remote write API. Query parameters are blocked on the allowed paths to prevent optional explain/diagnostic requests from broadening this small API contract. OPA authenticates the decision-client using a SHA-256 digest of a generated 32-byte random bearer token; the raw token is not stored in Rego, the ConfigMap or the release itself. The digest is an API credential verifier, not a grant to access Falcon or Lindworm. Keep even the verifier status private and restrict ConfigMap changes. Production may prefer workload identity/mTLS and stronger credential lifecycle controls.

OPA loads static filesystem policy/data at startup. The release is immutable and revision-addressed; API writes are denied. Updating a policy requires the reviewed release process and new ConfigMap. No hot reload or unmanaged Policy API.

### 3.3 Transport

This lab uses verified internal HTTPS. The OPA certificate must include the Service's fully qualified DNS name; the student validates an independently approved CA and hostname. The same certificate is used by the replicas behind this Service. The token is a separate service credential, **not** a user's Kong API key. Kubelet HTTPS health probes check reachability but do not verify the server certificate; the actual service and per-replica tests do.

## 4. Prerequisites and installation directory

- Gate 01, 02, 03 accepted reports and local configuration; Gate 03 temporary observer cleaned up. Gate 01 namespace UIDs must remain unchanged. Gate 03 final evidence is consumed, not rerun after its cleanup.
- Existing GKE, Gatekeeper, both kingdoms, and privately isolated Kong environment. Never target production or a shared cluster. Instructor reviews all API exposure paths, including any Gateway API routes, alternate Services, other proxies, RBAC and privileged access.
- Approved OPA **stable v1** CLI and matching reviewed official OPA container version/digest, compatible node architecture. Verify source and vulnerability/provenance review. Do not use a mutable image tag or an unreviewed CLI download. See https://www.openpolicyagent.org/docs under Getting Started / CLI for your approved version; use verified download/checksum or institutional package.
- Approved server certificate and private key for OPA's Service name and issuing CA PEM (an instructor-managed private lab CA, not a random downloaded certificate). Do not share a CA private key or embed it in K8s.
- Python 3.12, kubectl, gcloud, local OpenSSL for certificate validation and optional fixture test, RBAC to create the specified resources and inspect pods/ReplicaSets/EndpointSlices/logs, port-forward to named OPA Pods, and delete one **approved** disposable replica for controlled replacement.
- Enough capacity for two replicas; prefer two nodes if available.
- Use Linux/macOS/WSL private account and restricted files; native Windows users must enforce equivalent private directory ACLs.

Extract the ZIP after Gates 01–03 into the project root. Do not overwrite unrelated files.

```bash
cd Project9_OPA_Runtime
git status --short
opa version
python3 -m unittest discover -s tests/unit -p 'test_gate04_*.py'
```

The Python tests include synthetic API/evidence fixtures and a local HTTPS test; they do not establish live OPA/GKE correctness. The actual Rego test is skipped if the OPA CLI is unavailable. The release builder and the live validator **require** real pinned OPA CLI check/test success and cannot advance without it.

## 5. Prepare trust material and approved local config

First independently compare your approved context and GCP project. Never infer authorization to change a cluster from current CLI output.

```bash
kubectl config current-context
gcloud config get-value project
CTX='REPLACE_APPROVED_CONTEXT'
LAB_ID='REPLACE_APPROVED_LAB_ID'
umask 077
mkdir -p build/gate04/tls
cp requirements/gate04-config.example.yaml build/gate04-config.local.yaml
```

Derive the certificate DNS name from the accepted Gate 01 DNS target (the standard value is `opa-runtime-service.policy-system.svc.cluster.local`):

```bash
HOST=$(python3 -c 'import json; d=json.load(open("requirements/lab-config.local.yaml")); print("opa-runtime-service.policy-system.svc."+d["dns_target"].rstrip(".").removeprefix("kubernetes.default.svc."))')
printf '%s\n' "$HOST"
```

Have the authorized issuer provide a server certificate chain `build/gate04/tls/server.crt`, matching private key `build/gate04/tls/server.key`, and trusted issuing CA bundle `build/gate04-ca.pem`. The SAN must match the name above. Check dates, SAN and chain:

```bash
openssl x509 -in build/gate04/tls/server.crt -noout -dates -ext subjectAltName
openssl verify -CAfile build/gate04-ca.pem -verify_hostname "$HOST" build/gate04/tls/server.crt
python3 -c 'import hashlib,pathlib; print(hashlib.sha256(pathlib.Path("build/gate04-ca.pem").read_bytes()).hexdigest())'
```

Supply intermediate certs using `-untrusted` if required. Compare CA hash against trusted issued material; no insecure TLS bypass. Validate the private key pair according to the approved certificate procedure. Never print key material.

Edit `build/gate04-config.local.yaml`:
- `gate03_run_id` and `gate03_acceptance_ref`: final accepted Gate 03 run and actual approval reference.
- `opa_image`: exact approved immutable reference `REGISTRY/PATH/opa@sha256:...`.
- `opa_version`: exact stable v1 version, e.g. format `1.x.y`, as independently approved, not a suggested current version.
- `opa_review_ref`: approved image, CLI, certificate, release, RBAC, and isolation review reference.
- `ca_file` and `ca_sha256`: CA PEM (approved small issuer chain, max 64 KiB) and independently verified digest.
- `local_https_port`: local port for per-Pod tunnel, default 18444.
- `maximum_probe_age_minutes`: 60 by default.

Do not commit local config, credentials, TLS keys, rendered output or evidence.

## 6. Generate the decision credential and policy release

```bash
python3 gates/gate04-opa-runtime/opa_credentials.py
python3 policies/release/release_policy.py
```

The credential generator creates one private local file `build/gate04/decision-client.token`, mode 0600 in a restricted directory. It refuses overwrite. Never type the value in CLI arguments, URLs, terminal logs, Git, Jira or screenshots.

The release builder derives a high-entropy credential verifier (SHA-256), loads the business and API rules plus bootstrap JSON, computes the revision from canonical source/data, and requires real:
- OPA CLI exact version match.
- `opa check --strict` on the policy/data release.
- `opa test` on both supplied Gate 04 Rego test modules.

Output: `build/gate04/release/` with `authz.rego`, `api_authz.rego`, `data.json`, `release-metadata.json`. A SHA-256 revision is a content binding, not a digital signature. The data documents explicitly place the revision at `data.release.revision`, not in a separate ambiguous filename or HTTP result guessed by the caller. Offline test modules are not deployed. The generated ConfigMap contains only reviewed source/data (including the credential digest, never the raw token).

For troubleshooting, avoid passing `release-metadata.json` as deployable OPA data. The builder uses a temporary directory containing only the three runtime files to test.

## 7. Preflight and render

```bash
python3 gates/gate04-opa-runtime/validate.py --phase preflight
python3 gates/gate04-opa-runtime/render.py
```

Require automated preflight PASS and separate instructor approval. The validator confirms accepted Gate 03 evidence, original Gate 01 namespace identities, correct cloud/cluster, source binding, reruns OPA checks, and inventories ordinary Kubernetes Service/Ingress exposure and object name collisions. It doesn't inspect every possible route API, effective network enforcement or privileged access. Review those separately.

Render creates six non-secret manifests plus `plan.json` in `build/gate04/manifests`. The release ConfigMap is immutable and has its content-addressed name. No cluster changes by renderer/credential scripts.

Check permissions with instructor. Examples:

```bash
kubectl --context "$CTX" auth can-i create deployments -n policy-system
kubectl --context "$CTX" auth can-i create configmaps -n policy-system
kubectl --context "$CTX" auth can-i create secrets -n policy-system
kubectl --context "$CTX" auth can-i create serviceaccounts -n policy-system
kubectl --context "$CTX" auth can-i create pods -n security-testing
kubectl --context "$CTX" auth can-i create secrets -n security-testing
kubectl --context "$CTX" auth can-i create pods --subresource=portforward -n policy-system
```

Review read/cleanup permissions for the exact resources, access to logs, effective RBAC of runtime and unapproved lab identities, restrictive Secret audit/access policies, and cluster isolation. Do not grant cluster-admin or bypass existing Gatekeeper. Confirm the named Secret objects do not already belong to other workloads.

## 8. Create runtime resources in order

Use `kubectl create` (not client-side apply for secrets). The following creates one server TLS Secret and temporary probe credential Secret; values flow from local private files, not CLI arguments or printed manifest contents.

```bash
(
  set -e
  kubectl --context "$CTX" -n policy-system create secret tls opa-runtime-tls \
    --cert=build/gate04/tls/server.crt --key=build/gate04/tls/server.key
  kubectl --context "$CTX" -n policy-system label secret opa-runtime-tls \
    app.kubernetes.io/part-of=project9-opa-runtime daneel.lab/id="$LAB_ID"
  kubectl --context "$CTX" -n security-testing create secret generic gate04-opa-probe-token \
    --from-file=token=build/gate04/decision-client.token
  kubectl --context "$CTX" -n security-testing label secret gate04-opa-probe-token \
    app.kubernetes.io/part-of=project9-opa-runtime daneel.lab/id="$LAB_ID"
)
```

If any create fails, stop and reconcile exact object ownership. Never overwrite/reuse an unknown Secret.

With the approved context still active and instructor review complete:

```bash
(
  set -e
  D=build/gate04/manifests
  for f in opa-sa.yaml opa-config.yaml opa-deployment.yaml opa-runtime-service.yaml; do
    kubectl --context "$CTX" create --dry-run=server -f "$D/$f"
    kubectl --context "$CTX" create -f "$D/$f"
  done
)
kubectl --context "$CTX" -n policy-system rollout status deployment/opa-runtime --timeout=180s
kubectl --context "$CTX" -n policy-system get deploy,pods,svc -o wide
kubectl --context "$CTX" -n policy-system get endpointslices -l kubernetes.io/service-name=opa-runtime-service
```

Expect two Ready Pods and exact private port 8181. OPA runs as non-root with no automounted K8s API credential, dropped capabilities, read-only root, bounded resources, immutable policy and read-only TLS mount. The Deployment uses Recreate for later deliberate policy changes, to avoid intentionally mixing old/new revisions; policy release cutover may interrupt service, and the PEP must fail closed until verified. Do not change replicas or policy in this exercise.

## 9. Run the in-cluster Service probe

The one-shot Python probe reuses the reviewed Gate 02 image, so students don't need an unapproved curl image. It mounts the temporary decision token read-only and loads the approved public CA without printing raw secrets. It connects directly to the exact Service DNS name over HTTPS.

```bash
(
  set -e
  D=build/gate04/manifests
  for f in gate04-opa-probe-sa.yaml gate04-opa-probe.yaml; do
    kubectl --context "$CTX" create --dry-run=server -f "$D/$f"
    kubectl --context "$CTX" create -f "$D/$f"
  done
)
kubectl --context "$CTX" -n security-testing get pod gate04-opa-service-probe -w
```

Stop watching with Ctrl-C when Succeeded. Don't print Secrets or dump arbitrary Pod logs. The validator independently reads the exact approved probe's short sanitized log and checks its fresh run identifier.

## 10. Validate OPA — expected 108 HTTPS cases

Only in the instructor-approved, disposable lab, explicitly enable harmless canary write-denial tests:

```bash
python3 gates/gate04-opa-runtime/validate.py --phase verify --approved-canary-tests
```

The validator first checks all live workload/security/configuration fields and EndpointSlice UIDs. After reading the fresh Service DNS probe results, it connects to each exact OPA Pod separately through a localhost-only port-forward, with the Service hostname used for TLS SNI and certificate validation. It closes each tunnel and checks replica and object stability afterward. Two requests to a load-balanced service alone cannot prove both replicas were addressed.

| Test group | One replica | Both replicas + Service |
|---|---:|---:|
| Health | 1 | 3 |
| Runtime revision read | 1 | 3 |
| Three identities × two kingdoms × five operations, default deny | 30 | 60 |
| Extra unknown/role-spoof/empty/null input denied | 4 | 8 |
| Service end-to-end valid operation denied | — | 1 |
| API access rejections (missing/invalid token, management, query/compile, writes, methods, diagnostics) | 15 | 33 |
| **Total** | **51** | **108** |

Results are exact HTTP codes and allowlisted classes. 69 explicit false decisions return **HTTP 200**, not 403. 33 OPA API calls return HTTP 401. 3 health and 3 revision checks complete the matrix. These are planned live cases, not pre-executed evidence.

The write tests are strictly fixed to a harmless, synthetic `gate04_canary` document or package. No writes to actual business, API authorization, release or IAM paths. They are expected to fail with 401. A surprising status (including successful PUT) stops the test immediately, and instructor must isolate the affected Pod and recover from the reviewed immutable release; never continue with a possibly changed instance. Without explicit instructor approval and the flag, validation is incomplete. Removing a canary from running memory is not proof of safety; recover the instance, investigate and repeat.

### Client failure contract

```json
{"result": false}
```

This is a valid policy denial. A future PEP may return 403 and must not dispatch a backend operation. A malformed, missing, null or string-valued result, non-200 response (including OPA API 401), timeout or unavailable PDP is indeterminate; future PEP maps it to 503 with no dispatch. Only exact Boolean true is permission to dispatch. The included pure Python `decision_contract.py` illustrates this parsing contract, not enforcement.

## 11. Instructor-approved controlled replica replacement

Record the passing verify run ID from the new evidence directory. Its metadata has Deployment, ConfigMap, Service, original two replica UIDs and the exact temporary probe UID. Keep the original probe evidence.

Review the baseline, live context/project, ownership and readiness, and confirm the other replica remains Ready. Open an appropriate approved watch if desired. Coordination must prevent concurrent rollout or other users. Perform only these exact disposable-lab operations:

1. Remove the **completed probe only**, after matching its UID and labels to the baseline. Keep its service account and temporary token Secret.
2. Identify one approved OPA Pod name and UID. Compare current UID to baseline immediately before deletion. Delete exactly that named Pod; do not delete the Deployment, scale to zero, or delete both replicas.

```bash
kubectl --context "$CTX" -n security-testing get pod gate04-opa-service-probe -o jsonpath='{.metadata.uid}{"\n"}'
# Instructor confirms exact UID/ownership and authorizes deletion:
kubectl --context "$CTX" -n security-testing delete pod gate04-opa-service-probe --wait=true

kubectl --context "$CTX" -n policy-system get pods -l app.kubernetes.io/name=opa-runtime -o wide
OPA_POD='REPLACE_EXACT_APPROVED_POD_NAME'
kubectl --context "$CTX" -n policy-system get pod "$OPA_POD" -o jsonpath='{.metadata.uid}{"\n"}{.metadata.ownerReferences}{"\n"}'
# Instructor confirms exact UID/ownership and remaining Ready replica:
kubectl --context "$CTX" -n policy-system delete pod "$OPA_POD" --wait=true
kubectl --context "$CTX" -n policy-system rollout status deployment/opa-runtime --timeout=180s
kubectl --context "$CTX" -n policy-system get pods -l app.kubernetes.io/name=opa-runtime
```

A new Pod UID must appear and the other original Pod UID must remain. This is a controlled recreation, not evidence of continuous availability during failure, zone redundancy, or tested PEP failure handling.

Render a fresh plan with a new probe UUID; recreate **only the temporary Pod**, not OPA resources:

```bash
python3 gates/gate04-opa-runtime/render.py --output build/gate04/recovery
kubectl --context "$CTX" create --dry-run=server -f build/gate04/recovery/gate04-opa-probe.yaml
kubectl --context "$CTX" create -f build/gate04/recovery/gate04-opa-probe.yaml
kubectl --context "$CTX" -n security-testing get pod gate04-opa-service-probe -w
```

After Succeeded, exit watch:

```bash
BASELINE_RUN='REPLACE_PASSING_GATE04_VERIFY_RUN_ID'
python3 gates/gate04-opa-runtime/validate.py --phase final \
  --plan build/gate04/recovery/plan.json --baseline-run "$BASELINE_RUN" --approved-canary-tests
```

Final repeats all 108 live cases and compares the approved baseline. Deployment and immutable ConfigMap UIDs/revision must remain the same, exactly one Pod UID replaced, the other retained, and fresh Service probe UID/run. If both changed, stop and obtain a new reviewed baseline; do not edit evidence.

## 12. Evidence and Definition of Done

Each run creates a separate `evidence/gate04-<lab>-<UTC>-<random>/` directory containing:

| File | Evidence |
|---|---|
| run-metadata.json | Prior Gate run, config hashes, exact image/CLI version pin, full policy revision, object and replica UIDs, probe and baseline IDs |
| gate-results.json | Mandatory PASS/FAIL/INCONCLUSIVE plus manual review/deferred |
| gate-report.md | Human-readable status |
| sanitized-events.jsonl | Test ID, status, result class, target and verified revision/UID; no raw credentials or untrusted response body |
| junit.xml | Test-run report |
| sha256-manifest.txt | Integrity hashes against captured evidence, not signing or immutable storage |

Exit 0 = automated PASS, 1 = FAIL, 2 = INCONCLUSIVE. Human approval is separately required. Do not sign off using synthetic test fixtures.

- [ ] Accepted earlier Gate evidence and namespaces, reviewed OPA image/CLI, TLS/CA and RBAC.
- [ ] Real OPA check/test completed; immutable revision released and live source matches.
- [ ] Two Ready replicas, each returns exactly the same reviewed revision and 34 explicit denials; exact 15 API denials each.
- [ ] Fresh Service probe and complete 108-case verify PASS.
- [ ] Single approved replacement, full final 108-case PASS and fresh independent proof.
- [ ] No ordinary Ingress or external Service; other exposure and privileged path review completed. Full NetworkPolicy proof deferred.
- [ ] Temporary probe Pod, SA and credential Secret cleaned; preserve OPA and approved release.
- [ ] SpeechOPS 80/100 or better, instructor acceptance.

## 13. Troubleshooting

| Symptom | Investigate |
|---|---|
| OPA check/test fails | Exact v1 CLI version, source rules and bootstrap data; do not bypass test to render. |
| CrashLoopBackOff | OPA CLI flags, image architecture, TLS file mount/readability and policy compilation; inspect redacted logs. |
| Pods not Ready | TLS/health, certificate Secret, resource capacity and scheduled nodes. |
| TLS client fails | CA hash, actual certificate SAN, chain, Cert Secret, DNS name or tunnel target. Never disable validation. |
| Valid token rejected | Exact token file mounted for probe, generated digest and immutable release, API path/method and correct OPA version. Never dump credentials. |
| 200 but result missing/true/string | Invalid bootstrap decision; stop and investigate source or revision mismatch. |
| Admin endpoint returns anything other than 401 | Fail; stop, review OPA auth flags and system.authz. If canary write accepted, isolate/recreate approved Pod from static release before continuing. |
| Service works but replica mismatch | Inspect owned Pods, ConfigMap references, Service selector and EndpointSlice targets; do not rely on sampling the Service. |
| Recovery mismatch | Compare exact UIDs and prior release; re-baseline only after review. |
| KIC direct routes still work | Expected authorization gap in isolated Gate 03; do not claim OPA automatically protects backend paths. |

## 14. Handoff

Follow [cleanup.md](cleanup.md), preserve OPA replicas, private Service, TLS, immutable ConfigMap, reviewed release and local decision credential in approved secure storage. Gate 05 introduces explicit, tested business grants in the canonical Rego module; it is a policy release, not a modification of running Pods or an HTTP management API call.

References: [OPA concepts](https://www.openpolicyagent.org/docs), [OPA security](https://www.openpolicyagent.org/docs/security), [OPA Kubernetes deployment](https://www.openpolicyagent.org/docs/deploy/k8s), [OPA CLI](https://www.openpolicyagent.org/docs/cli).

## 15. Jira work breakdown

Six stories belong to [KONG-5](https://theowaf.atlassian.net/browse/KONG-5). Do not close any based on delivery of teaching artifacts alone.

| Jira | Deliverable |
|---|---|
| [KONG-31](https://theowaf.atlassian.net/browse/KONG-31) | Approved prerequisites and trust material |
| [KONG-32](https://theowaf.atlassian.net/browse/KONG-32) | Immutable deny-all policy release |
| [KONG-33](https://theowaf.atlassian.net/browse/KONG-33) | Protect OPA decision and management APIs |
| [KONG-34](https://theowaf.atlassian.net/browse/KONG-34) | Replicated private OPA runtime |
| [KONG-35](https://theowaf.atlassian.net/browse/KONG-35) | Per-replica decision checks and recovery |
| [KONG-36](https://theowaf.atlassian.net/browse/KONG-36) | Fail-closed contract, evidence, SpeechOPS |
