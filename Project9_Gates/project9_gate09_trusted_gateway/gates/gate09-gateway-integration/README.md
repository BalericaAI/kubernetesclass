# Project 9 — Gate 09: Trusted Gateway Integration

Epic: [KONG-10](https://theowaf.atlassian.net/browse/KONG-10)  
Prerequisite: accepted Gate 08 including recovery and probe cleanup.  
Outcome: authenticated calls through Kong exercise the real Python PEP, OPA policy and backend. **Isolated classroom environment only.**

## 1. Why this matters

In Gate 03, Kong knew who was calling, but authentication alone did not determine whether the caller could restart a service. In Gate 07, we built the Policy Enforcement Point (PEP) but deliberately kept it locked: trusting a header was not enough. In Gate 08, we tested actual transport to OPA and the backends. Now we connect these halves.

Kong is the security desk that checks the badge. PEP trusts the desk only over a separately authenticated connection. It asks OPA whether that person is allowed to perform a specific operation. It executes only when OPA returns a verified, explicit allow for the approved policy revision. OPA does not execute the operation; AI does not make the authorization decision.

```mermaid
flowchart TD
    A[Lab client] -->|HTTPS - key-auth| K[Kong private ClusterIP]
    K -->|Mutual TLS - verified identity| P[Python PEP - ops :8080]
    P -->|HTTPS scoped decision request| O[OPA - policy-system :8181]
    O -->|Boolean + revision + trace| P
    P -->|Explicit allow only - private HTTP| F[Falcon :12000]
    P -->|Explicit allow only - private HTTP| L[Lindworm :3653]
    P --> E[Structured PEP logs]
    F --> E2[Independent backend receipts]
    L --> E2
    E --> V[Gate 09 evidence]
    E2 --> V
```

| Layer | Responsibility |
|---|---|
| Kong | External TLS, key-auth, canonical consumer identity headers, route forwarding |
| PEP | Authenticate transport peer, validate request, generate trace, ask policy, enforce decision and log |
| OPA | Deterministic IAM rules; fail closed on unavailable or invalid answer |
| Falcon/Lindworm | Simulated operations and independent execution receipts; no state mutation |
| Gate 10 | Actual CNI-enforced network isolation and bypass testing; still mandatory |

Use **two independent upstream CAs**: server CA authenticates PEP to Kong; exclusive client CA authenticates Kong to PEP. Neither caller API keys nor the external Gate 03 CA authenticate Kong to PEP. PEP trusts the overwritten consumer name and ID only within its client-cert-required TLS listener. The client CA must issue **only** to the approved Kong service identity; a leaked Kong key or another issued cert would undermine that trust. Kong and KIC are privileged security boundaries.

## 2. Prerequisites and review

- Same isolated GKE cluster, approved context, configs, prior evidence/release files and Gate 04 local OPA token/CA; preserve the accepted Gate 08 plan and final evidence. Remove Gate 08 probe Pods and SA using its cleanup instructions; remove the Gate 03 temporary observer. No unrelated traffic while validating.
- Kong private ClusterIP, one Ready proxy Pod for the classroom validation. KIC **3.4+** with compatible supported Gateway, watched ops and security-testing namespaces and permissions for scoped Secrets/ConfigMap.
- Python 3.12 and earlier dependencies, kubectl, gcloud, Docker/buildx, approved OPA CLI, OpenSSL. Linux/macOS/WSL recommended. Shell tracing off; do not commit or upload private files.
- Instructor reviews exact versions, Kong effective route config, header overwrite, no anonymous authentication, TLS SNI/hostname verification, CA exclusivity, key custody and isolation. Review other routing APIs, Gateway API, TCPIngress, Kong Admin configuration, global plugins, RBAC and bypass Services separately. Standard Ingress inventory alone is insufficient.
- Service host-header controls HTTP Host, **not a portable guarantee of TLS SNI**. Determine the actual upstream name from your deployment. Ensure the exact verified name is in the server SAN, with no wildcard or TLS verification bypass. Stop if the version cannot verify upstream TLS. Do not publish the gateway.
- Gate 10 is not yet deployed; direct in-cluster access to backend remains a risk.

From the Project 9 root:

```bash
export CTX='REPLACE_APPROVED_CONTEXT'
export LAB_ID='REPLACE_APPROVED_LAB_ID'
G=gates/gate09-gateway-integration
kubectl config current-context
gcloud config get-value project
kubectl --context "$CTX" get deploy,svc -n ops
kubectl --context "$CTX" get deploy,pods -n policy-system
mkdir -p build
umask 077
```

## 3. Build the runtime image

Use the existing registry, approved base digest and node architecture. Build at the project root. Review the inherited dependency versions; scan the image and retain provenance/digest.

```bash
export BASE_IMAGE='REPLACE_APPROVED_PYTHON_BASE_AT_SHA256'
export RUNTIME_TAG='REPLACE_APPROVED_ARTIFACT_REGISTRY_IMAGE:gate09'
docker build --build-arg PYTHON_BASE_IMAGE="$BASE_IMAGE" -f apps/pep/Dockerfile.gate09 -t "$RUNTIME_TAG" .
docker push "$RUNTIME_TAG"
docker buildx imagetools inspect "$RUNTIME_TAG"
PYTHONPATH="$G" python -c 'from common9 import source9; print(source9())'
```

The new runtime uses TLS 1.2+, requires client certificates, pins the exclusive CA hash and disables forwarded proxy identity trust. No plaintext application socket, no probe in the runtime image. TCP health probes establish only listener availability. Backend traffic remains private HTTP as in Gate 02; OPA uses its existing approved HTTPS and scoped bearer token. Do not claim end-to-end mTLS.

## 4. Generate dedicated lab PKI

Confirm the hostname through the KIC review before generating. Use approved OpenSSL, WSL/private ACLs if on Windows.

```bash
UPSTREAM='pep-service.ops.svc.cluster.local' # example, not a verified SNI
python "$G/certificates.py" --hostname "$UPSTREAM" --directory build/gate09-tls
# Add --extra-san exact.reviewed.name when another exact DNS SAN is required.
```

The script creates two independent roots (90 days), short-lived leaves (30 days) with serverAuth/clientAuth purposes, checks the chain, hostname, expiration and key match, and prints only two CA SHA-256 hashes. Keep root signing keys offline. Never mount them in Kubernetes or attach them to evidence. Client leaf/key is only for Kong via KIC; server leaf/key only for PEP. This lab does not implement automated revocation or enterprise PKI.

## 5. Review and render

```bash
cp requirements/gate09-config.example.yaml build/gate09-config.local.yaml
# Edit accepted Gate 08 final run ID, instructor approval, runtime image digest,
# source hash, KIC review ref, reviewed upstream hostname and both CA hashes.
# Preserve previous approved configurations and release/evidence files.
python "$G/render.py"
python "$G/generate_credentials.py"
python "$G/validate.py" --phase preflight
PRE='REPLACE_GATE09_PREFLIGHT_PASS_RUN_ID'
```

The renderer verifies prior evidence and policy revision, local TLS files, and outputs six non-secret JSON-as-YAML manifests and a hashed plan in build/gate09. The credential generator writes two private Secret JSONs in build/gate09-credentials only. Never distribute them. Validator checks approved context, cluster, namespace and runtime identities, config and names. Automated PASS and human approval are required before mutation.

## 6. Remove direct routes BEFORE enabling new PEP route

Confirm ownership and UIDs against preflight, and establish exclusive lab window. Remove exactly the legacy Gate 03 routes, not entire namespaces.

```bash
kubectl --context "$CTX" -n falcon get ingress gate03-falcon -o custom-columns=NAME:.metadata.name,UID:.metadata.uid
kubectl --context "$CTX" -n lindworm get ingress gate03-lindworm -o custom-columns=NAME:.metadata.name,UID:.metadata.uid
# Confirm IDs against accepted preflight.
kubectl --context "$CTX" -n falcon delete ingress gate03-falcon --wait=true
kubectl --context "$CTX" -n lindworm delete ingress gate03-lindworm --wait=true
kubectl --context "$CTX" get ingress -A
```

Wait for actual KIC reconciliation and confirm no data-plane direct routes or observer remain using the approved private control plane. Deleting resources alone does not prove sync. A short unavailable window is intentional. On failure do not restore an ungoverned direct route.

## 7. Install scoped trust and target

Create new Secrets; never copy signing keys to cluster. Use the valid, approved Gate 03 leaf/key, with the same original hostname, and existing trusted CA. Adapt paths only to previous approved configuration.

```bash
T=build/gate09-tls
kubectl --context "$CTX" -n ops create secret generic gate09-pep-server \
  --from-file=tls.crt="$T/server.crt" \
  --from-file=tls.key="$T/server.key" \
  --from-file=client-ca.crt="$T/client-ca.crt"
kubectl --context "$CTX" -n ops create secret tls gate09-kong-client \
  --cert="$T/client.crt" --key="$T/client.key"
kubectl --context "$CTX" -n ops create secret tls gate09-edge-tls \
  --cert=build/gate03-tls/server.crt --key=build/gate03-tls/server.key
kubectl --context "$CTX" -n ops label secret gate09-pep-server gate09-kong-client gate09-edge-tls \
  app.kubernetes.io/part-of=project9-opa-runtime daneel.lab/id="$LAB_ID"
kubectl --context "$CTX" create -f build/gate09/server-ca.yaml
kubectl --context "$CTX" apply -f build/gate09/pep-deployment.yaml
kubectl --context "$CTX" -n ops rollout status deploy/policy-enforcement-point --timeout=180s
kubectl --context "$CTX" apply -f build/gate09/pep-service.yaml
kubectl --context "$CTX" create -f build/gate09/key-auth.yaml
kubectl --context "$CTX" create -f build/gate09-credentials/gate09-chopper-key-v1.json
kubectl --context "$CTX" create -f build/gate09/chopper-consumer.yaml
kubectl --context "$CTX" create -f build/gate09/target-ingress.yaml
kubectl --context "$CTX" -n ops get deploy,pods,svc,ingress
```

Inspect non-sensitive annotations and KIC sync. Confirm effective upstream HTTPS, client certificate, verification set true, trusted server CA, exact TLS hostname, no retries, and preserved prefixes. Never print full Secrets or full Kong config. If you see 502/503, diagnose mTLS and policy rather than disabling controls. The new private Service stays port 8080; PEP is TLS-only. Key-auth uses the header, hides credentials, no anonymous fallback. Existing PEP SA remains tokenless.

## 8. Validate baseline

```bash
python "$G/validate.py" --phase baseline --previous-run "$PRE"
BASE='REPLACE_GATE09_BASELINE_PASS_RUN_ID'
```

Expected operation matrix is independent from the policy data.

| Principal | Falcon | Lindworm |
|---|---|---|
| chewbacca | read, status, write, restart | none |
| darth-malgus | none | read, status, write, restart |
| hk-47 | read, status | read, status |
| chopper | read, status, write, restart | read, status |

All delete requests denied. 4 principals × 2 kingdoms × 5 operations = 40 cases (18 allow, 22 deny). Additional 10 authentication negatives (missing, invalid, forged without key, synthetic query/body values), 2 valid HK-47 keys with duplicate forged privileged identity headers, 3 retired paths, and 3 invalid PEP operations = **58**. The key-auth config together with synthetic query/body negatives establishes header-only behavior; never put a real key into a URL/body. Separately probe direct unauthenticated TLS and plaintext PEP with forged identity; no HTTP response or new events.

Each allowed operation requires a PEP-generated trace distinct from the caller's canary, verified policy revision and precisely one backend receipt with same trace/resource/operation and live Pod UID. Denials and unavailable routes must not dispatch. Validate before/after logs within exclusive window, reject truncation or unexpected events and changes in runtime identity. Sanitized evidence contains IDs/results only, never raw secrets, request or response bodies.

## 9. Rotate Chewbacca's v2 key to v3

```bash
kubectl --context "$CTX" create -f build/gate09-credentials/gate09-chewbacca-key-v3.json
kubectl --context "$CTX" -n security-testing patch kongconsumer gate03-chewbacca \
  --type=merge -p '{"credentials":["gate09-chewbacca-key-v3"]}'
# Wait for KIC sync. No old key in active references.
python "$G/validate.py" --phase final --previous-run "$BASE"
```

Final repeats 58 requests with active keys plus two old-key rejections (one per kingdom) = **60**. Still exactly 18 independent receipts. Retain v2 locally until negative checks and instructor acceptance. IAM scopes must not change when authentication secrets change. Follow cleanup.md afterward.

## 10. Evidence and Definition of Done

Run folders under evidence/gate09-* contain run-metadata.json, gate-results.json, gate-report.md, junit.xml, sanitized-events.jsonl and sha256-manifest.txt. Exit codes: 0 PASS, 1 FAIL, 2 INCONCLUSIVE. Hashes detect accidental changes, not tampering by someone who controls the evidence and hash files; independent protected retention/signatures are needed in production.

- [ ] Prior chain, preflight, baseline and final accepted.
- [ ] Legacy routes absent and KIC actual state reviewed; Kong target only to PEP.
- [ ] Verified mutual TLS, exclusive client CA, canonical identity header handling.
- [ ] 58 then 60 edge cases and 18 independently correlated receipts each time; zero unexpected dispatches.
- [ ] Old key rejected and new key retains same permissions.
- [ ] No public gateway or Admin API; reviewer inspects other routing APIs and network access.
- [ ] SpeechOPS ≥80/100 with no critical misconceptions.
- [ ] Instructor signoff before Gate 10. No claim of production readiness.

| Symptom | Investigate |
|---|---|
| 401 at Kong | Active Secret reference, KIC sync, header |
| 401 at PEP | Canonical consumer headers, duplicate/anonymous identity; never bypass mTLS |
| 403 from PEP | Authenticated principal denied by OPA; correlate trace/revision |
| 404 | Retired route or unknown path; PEP trace distinguishes its rejection |
| 502 at Kong | TLS client cert, CA, effective SAN/SNI, service endpoints |
| 503 at PEP | Policy timeout, invalid revision/envelope; fail closed |
| TCP Ready but request fails | Probe only verifies listener; test real mTLS through edge |

Do not claim universal path normalization resistance or network isolation; the real gateway normalizer needs explicit review/test. Production also requires certificate rotation/revocation, independent retention, scalable trust infrastructure and replay/idempotency controls.

## References

- [Kong Ingress Controller annotations](https://developer.konghq.com/kubernetes-ingress-controller/reference/annotations/)
- [Upstream TLS verification](https://developer.konghq.com/kubernetes-ingress-controller/verify-upstream-tls/)
- [Kong key-auth](https://developer.konghq.com/plugins/key-auth/)
- Project 9 architecture, threat model and Gates 03, 07 and 08
