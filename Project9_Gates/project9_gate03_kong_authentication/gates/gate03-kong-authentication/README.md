# Gate 03 — Kong Authentication
## Two Kingdoms, One Law · KONG-4

**Daneel Center of Cloud, AI & DevOps — Kubernetes Security Engineering**

[Architecture](../../architecture.md) · [Threat model](../../threat-model.md) · [Directory specification](../../directory.md) · [Jira KONG-4](https://theowaf.atlassian.net/browse/KONG-4)

## 1. Mission: who are you, and what can you do?

Imagine entering a large office building. The front desk checks your employee badge. This establishes that you are an employee. It does **not** mean that you can open the finance records, enter the data center, or delete payroll.

Kong in this Gate is the front desk. It validates a unique API key and determines the associated Consumer. Later, OPA determines what that identity is allowed to do and the Python PEP enforces that decision.

Business value: central authentication, credential rotation and revocation, predictable routing, verified identity propagation, less credential exposure, and reusable security controls. Gate 03 deliberately demonstrates why authentication alone is insufficient.

```mermaid
flowchart LR
  C["Chewbacca / Darth Malgus / HK-47"]
  K["Existing Kong gateway<br/>HTTPS + key-auth"]
  F["/falcon/* → Falcon<br/>ClusterIP :12000"]
  L["/lindworm/* → Lindworm<br/>ClusterIP :3653"]
  I["/gate03/identity<br/>temporary observer :8080"]
  C -->|"API key in header, verified TLS via localhost tunnel"| K
  K --> F
  K --> L
  K --> I
  F --> R["Independent operation receipts"]
  L --> R
  I --> R2["Sanitized identity observations"]
```

The application routes are intentionally authentication-only. All write/restart/delete operations are the Gate 02 no-op simulations. **No real mutation is allowed.** These routes must remain inside the approved isolated student environment and will be explicitly retired in Gate 09. ClusterIP alone is not network isolation. Internal gateway-to-backend HTTP is a documented lab exception; no production traffic or real identities.

## 2. Scope and prerequisites

- Accepted Gate 01 and Gate 02 final evidence plus instructor approval; both original backends Running/Ready. Extract this ZIP on top of Gates 01 and 02.
- Existing, healthy **Kong Ingress Controller (KIC 3.x)** and compatible Kong Gateway version, using Kubernetes Ingress, KongConsumer and KongPlugin CRDs. Review the exact installed versions and API fields before deploying. Do not reinstall/upgrade Project 8, disable Gatekeeper, or grant cluster-admin.
- A privately isolated **ClusterIP-only Kong proxy** with exactly one ready gateway Pod for this introductory proof. This restriction ensures rotation and spoofing are verified on the actual tested data plane. If your Project 8 deployment is multi-replica, publicly reachable or uses Gateway API only, stop and use an instructor-approved isolated equivalent or extend the proof to all data planes; do not scale or reconfigure a shared environment just to get a PASS.
- KIC watches `falcon`, `lindworm`, and `security-testing`. Its ingress class, controller, namespace scope, credential type and existing route/plugin conflicts must be reviewed.
- An exact approved private hostname (e.g. `gate03-student.lab.example`) with an instructor-issued server certificate and chain, matching private key, and approved CA PEM. No public DNS or external IP is required; the client connects to localhost with correct SNI and Host header. The CA is not inferred from a network peer.
- Python 3.12 (validator is standard-library only), kubectl, gcloud, approved image from Gate 02, ability to create the owned resources and inspect deployments, endpoints, logs, Ingresses and Consumers. RBAC permission for `pods/portforward` to the approved Kong proxy.
- Instructor verifies that existing Kong Admin API, other Services, host networking, routes (including Gateway API, catch-all and global plugins), log plugins and forwarding settings do not introduce alternate exposure or leak API keys. The script does not prove all exposure paths or inspect gateway secrets.
- Use Linux/macOS/WSL in a private user account on a trusted workstation. Credential generation protects POSIX files; if using Windows native, enforce equivalent private directory ACLs yourself before creating key files.

### Consumers (identity, not role grants yet)

| Consumer | Secret reference initially | Future Gate 05 role |
|---|---|---|
| chewbacca | gate03-chewbacca-key-v1 | Falcon operator |
| darth-malgus | gate03-darth-malgus-key-v1 | Lindworm operator |
| hk-47 | gate03-hk-47-key-v1 | Auditor in both |

Chopper joins in Gate 06. The above roles are **not enforced in this Gate**. Never include role claims in the credential or treat a key as authorization.

## 3. Working directory and test locally

All commands assume the project root and Bash. Preserve the earlier files.

```bash
cd Project9_OPA_Runtime
git status --short
python3 -m unittest discover -s tests/unit -p 'test_gate03_*.py'
```

The local suite tests the generator, key protection, trace/response evidence, identity sanitization, credential rotation cases, wrong-cluster guard and local TLS verification with an ephemeral test certificate (requires OpenSSL for that one case). It does not run a live Kong or Kubernetes cluster.

## 4. Prepare and review certificate and config

Confirm approved context and active GCP project against the trusted Gate 01 configuration before operating on the cluster.

```bash
kubectl config current-context
gcloud config get-value project
CTX='REPLACE_APPROVED_KUBERNETES_CONTEXT'
HOST='REPLACE_APPROVED_PRIVATE_CERTIFICATE_DNS_NAME'
umask 077
mkdir -p build/gate03-tls
cp requirements/gate03-config.example.yaml build/gate03-config.local.yaml
```

Obtain the private lab server certificate chain (`build/gate03-tls/server.crt`), corresponding server key (`build/gate03-tls/server.key`), and CA bundle (`build/gate03-ca.pem`) from the approved issuing process. Never place the CA private key inside Kubernetes or a student repository. Check SAN, dates and chain using the approved OpenSSL installation:

```bash
openssl x509 -in build/gate03-tls/server.crt -noout -subject -dates -ext subjectAltName
openssl verify -CAfile build/gate03-ca.pem -verify_hostname "$HOST" build/gate03-tls/server.crt
python3 -c "import hashlib,pathlib; print(hashlib.sha256(pathlib.Path('build/gate03-ca.pem').read_bytes()).hexdigest())"
```

For intermediates, supply the intermediate chain separately to `openssl verify -untrusted` as appropriate; the Kubernetes Secret certificate file must contain the required server chain. Compare the CA hash against the independently approved trust material. A self-signed unknown peer or `curl -k` is not acceptable.

Edit `build/gate03-config.local.yaml`:
- `gate02_run_id`: exact passing Gate 02 **final** run.
- `gate02_acceptance_ref`: actual instructor approval.
- `kong_review_ref`: approved version, ingress class, private exposure, TLS and plugin/log review reference.
- `ingress_class`: installed approved KIC ingress class.
- `hostname`: exact approved SAN hostname, not a wildcard.
- `ca_file`: path relative to the project (or approved absolute path).
- `ca_sha256`: lower-case 64-hex digest of verified CA bundle bytes.
- `local_https_port`: private workstation port (18443 default).

The Kong proxy namespace, name and HTTPS service port are inherited from Gate 01. Gate 03 uses the actual ready proxy Pod behind that Service and its EndpointSlice port. No new LoadBalancer or public firewall rules are needed.

## 5. Preflight and render

```bash
python3 gates/gate03-kong-authentication/validate.py --phase preflight
python3 gates/gate03-kong-authentication/render.py
```

Stop unless preflight returns 0 and the instructor approves the change. Review the 12 non-secret YAML-compatible JSON manifests. The canonical generator prevents inconsistent duplicate policies.

Sample plugin configuration:

```yaml
apiVersion: configuration.konghq.com/v1
kind: KongPlugin
metadata:
  name: gate03-key-auth
  namespace: falcon
plugin: key-auth
config:
  key_names: [apikey]
  key_in_header: true
  key_in_query: false
  key_in_body: false
  hide_credentials: true
```

There is no anonymous fallback, and no ACL or role policy. The same configuration is generated in the three route namespaces. The Ingresses specify an exact host, Kong ingress class, HTTPS-only protocol, and prefix stripping. Falcon's Ingress references `gate03-edge-tls` in its namespace for the shared host/SNI; do not create duplicate certificates for that exact hostname in other namespaces.

Ask the instructor to check effective permissions:

```bash
kubectl --context "$CTX" auth can-i create kongplugins.configuration.konghq.com -n falcon
kubectl --context "$CTX" auth can-i create ingresses.networking.k8s.io -n falcon
kubectl --context "$CTX" auth can-i create kongconsumers.configuration.konghq.com -n security-testing
kubectl --context "$CTX" auth can-i create secrets -n security-testing
kubectl --context "$CTX" auth can-i create secrets -n falcon
kubectl --context "$CTX" auth can-i patch kongconsumers.configuration.konghq.com -n security-testing
```

Repeat for the other namespaces as applicable, plus observer SA/Pod/Service, TLS secret, read/log/endpoint operations and scoped cleanup. Obtain approved access to the Kong Pod port-forward subresource. If the admission webhook denies creation or you lack rights, obtain authorized assistance; do not disable controls.

## 6. Create credentials securely

```bash
python3 gates/gate03-kong-authentication/credentials.py
```

The script generates 32 random bytes of entropy per consumer, stores each key only inside a private per-consumer Secret JSON file under `build/gate03/credentials/`, and refuses overwrite. Secret metadata carries KIC 3.x `konghq.com/credential: key-auth`; not the deprecated credential field. Kubernetes Secret data is not encryption by itself: apply the organization's RBAC and encryption-at-rest policy.

Do **not** cat the files, put keys in shell arguments, put keys on a slide, use actual keys in URLs, paste them in Jira, or commit them. Use a private workstation, disable shell tracing, and keep secrets from terminal/session recording. Verify that Kong logging plugins do not capture credential headers and that Kubernetes audit policy protects Secret request bodies.

Use `kubectl create`, not client-side apply (avoids duplicating secret contents in last-applied annotation). The existing lab must not already contain any of these exact Secret names. If a create fails, stop and reconcile ownership; do not automatically delete or overwrite.

```bash
(
  set -e
  kubectl --context "$CTX" -n falcon create secret tls gate03-edge-tls \
    --cert=build/gate03-tls/server.crt --key=build/gate03-tls/server.key
  kubectl --context "$CTX" -n falcon label secret gate03-edge-tls \
    app.kubernetes.io/part-of=project9-opa-runtime app.kubernetes.io/component=gate03-authentication \
    daneel.lab/id=REPLACE_APPROVED_LAB_ID
  for file in build/gate03/credentials/*-key-v1.json; do
    kubectl --context "$CTX" create -f "$file"
  done
)
```

If TLS Secret labeling fails after creation, reconcile the exact owned object; never use `--overwrite` indiscriminately.

## 7. Create observer and Kong objects in order

The observer is a temporary tiny HTTP process reusing the Gate 02 image with an embedded reviewed script. It does not expose raw headers, credential identifiers, API keys, arbitrary identity names or other request content. It reports only whitelisted identity fields, counts, booleans and trace IDs. It is not a trusted PEP and must be removed at the end.

Inspect the generated manifests. Run server-side dry run before each non-secret creation; the TLS and credential Secrets must already exist for admission references. Execute only after independent scope and routing review:

```bash
(
  set -e
  D=build/gate03/manifests
  for file in "$D"/security-testing-serviceaccount-gate03-identity.yaml \
              "$D"/security-testing-service-gate03-identity.yaml \
              "$D"/security-testing-pod-gate03-identity.yaml \
              "$D"/*-kongconsumer-*.yaml \
              "$D"/*-kongplugin-*.yaml \
              "$D"/*-ingress-*.yaml; do
    kubectl --context "$CTX" create --dry-run=server -f "$file"
    kubectl --context "$CTX" create -f "$file"
  done
)
```

Verify normal readiness and controller synchronization; don't dump Secret values or gateway config. Kong may need time to reconcile asynchronously.

```bash
kubectl --context "$CTX" -n security-testing wait --for=condition=Ready pod/gate03-identity --timeout=120s
kubectl --context "$CTX" -n security-testing get kongconsumer,kongplugin,ingress
kubectl --context "$CTX" -n falcon get kongplugin,ingress
kubectl --context "$CTX" -n lindworm get kongplugin,ingress
```

Inspect KIC reconciliation events and redacted logs using the approved Project 8 procedure. The Kong Admin API must not be published even for troubleshooting.

## 8. Verify authentication and the authorization gap

```bash
python3 gates/gate03-kong-authentication/validate.py --phase verify
```

The script checks the exact live configuration and identity. It starts a bounded local tunnel using kubectl to the approved single gateway Pod, binds **127.0.0.1 only**, uses the approved CA and hostname during TLS handshake, sends fixed synthetic requests without external proxies or redirects, then closes the tunnel. It never prints credentials or returned arbitrary error bodies. Port conflict, TLS failure, invalid evidence and incomplete log collection block acceptance.

### Actual expected cases (not executed until students deploy)

| Case | Count | Expected |
|---|---:|---|
| Each of 3 valid Consumers × 2 kingdoms × 5 operations | 30 | HTTP 200 and simulated backend receipt |
| Missing, invalid, spoof-without-key, dummy query credential, dummy body credential (each kingdom) | 10 | HTTP 401 and no matching observed execution |
| Normal identity and conflicting duplicate/mixed-case identity headers (each Consumer) | 6 | HTTP 200 — correct single Kong username and ID, no upstream API key and no anonymous marker |
| Identity endpoint missing, invalid, spoof-without-key | 3 | HTTP 401, no matching observed identity event |
| **Verify total** | **49** | 36 successful observations/receipts, 13 rejected requests |

The two dummy credential-location cases deliberately use invalid **non-secret** values, not real keys in URLs and bodies. Header-only configuration is verified independently; the dummy cases alone would not prove that valid credentials in other locations are rejected.

The observer checks the same route-scoped key-auth plugin configuration used on the kingdoms. Actual backend operations prove the gateway dispatched through those routes, while identity header evidence comes from the dedicated observer. This does **not** prove that the future PEP path is trustworthy; Gate 09 repeats spoof checks on that path, and Gate 10 verifies restricted network access.

### The critical lesson

Chewbacca can authenticate and execute the simulated Lindworm restart. HK-47 can authenticate and execute a simulated write/delete. This should alarm students: there is no authorization decision yet. Compare this Gate's 30 allowed authenticated operation combinations against Gate 05's intended 12 allows / 18 denies for three consumers. This demonstrates the architectural need for runtime OPA and PEP.

For actual service configuration, key-auth protects credentials and identifies the consumer. Where the HTTP listener is available, instructor verifies in the private environment without any credential that HTTP requests do not reach the protected routes (426 or the explicitly reviewed redirect behavior). Do not publish a port just for this test.

## 9. Rotate and revoke Chewbacca's key

A credential is not revoked merely because a second key exists. Record the passing verify run ID before making changes. Review the current consumer UID and exact active references in the evidence and live inventory. Only approved lab-owned Secret and Consumer may change; other consumers retain their keys.

```bash
python3 gates/gate03-kong-authentication/credentials.py --rotate
kubectl --context "$CTX" create -f build/gate03/credentials/gate03-chewbacca-key-v2.json
kubectl --context "$CTX" -n security-testing patch kongconsumer gate03-chewbacca --type=json \
  -p='[{"op":"test","path":"/credentials","value":["gate03-chewbacca-key-v1"]},{"op":"replace","path":"/credentials","value":["gate03-chewbacca-key-v2"]}]'
```

The JSON Patch test prevents accidental replacement if the active list differs. KIC reconciles the newly referenced credential to Kong; wait for the approved configuration sync. Retain the old **local** credential file temporarily so the checker can actually test the revoked key, but never send it elsewhere. The old Secret remains unreferenced until cleanup.

```bash
BASELINE_RUN='REPLACE_PASSING_GATE03_VERIFY_RUN_ID'
python3 gates/gate03-kong-authentication/validate.py --phase final --baseline-run "$BASELINE_RUN"
```

Final repeats all 49 tests with the new Chewbacca credential and adds **three actual old-key rejections** (both kingdoms and the identity observer), for 52 cases. It verifies the same gateway Pod, same resource UIDs, Gate 02 proof and configuration, the exact current Secret references, and independent logs. A successful new key without actual rejected old-key requests is not revocation evidence.

If final fails, don't restore a potentially compromised old key. Retain the isolated scope, stop access if needed, review KIC sync, diagnose and re-run with instructor approval. A replaced gateway Pod or observer invalidates the controlled rotation comparison; obtain a fresh approved baseline and rotation plan, rather than editing evidence.

## 10. Evidence and exit criteria

Each invocation writes a unique `evidence/gate03-<lab>-<UTC>-<random>/` directory:

| File | Value |
|---|---|
| run-metadata.json | Gate/phase, trace-linked run identity, configuration hashes, gateway/namespace/object/backend UIDs and baseline |
| gate-results.json | Mandatory and human-review check statuses |
| gate-report.md | Human-readable assessment |
| sanitized-events.jsonl | Known case IDs/status, traces, vetted operation receipts and observer events; no keys |
| junit.xml | CI test output |
| sha256-manifest.txt | File integrity checks (not signing or immutable audit storage) |

0 = automated PASS; 1 = FAIL; 2 = INCONCLUSIVE. Statuses REVIEW and DEFERRED cannot substitute for human approval or later controls. Local reports are not proof of completeness of all logging; the checker matches positive events and searches the bounded independently retrieved Pod logs for rejected traces, and rejects possibly truncated logs. No unrelated actions may run concurrently in the lab.

Definition of Done:

- [ ] Gate 02 evidence and environment identity verified.
- [ ] Approved Kong/KIC, CA, TLS, private exposure, route/plugin and credential review.
- [ ] Three separate consumers and protected routes, no anonymous fallback.
- [ ] 49-case verify PASS and 52-case final PASS after actual rotation.
- [ ] Exact receipts and identity events matched; no matching rejected traces in observed upstream logs.
- [ ] Old credential Secret removed and local old key retired after evidence; temporary identity observer removed using [cleanup.md](cleanup.md).
- [ ] Restricted remaining authN-only routes recorded for Gate 09 removal; no public route or authorization claim.
- [ ] SpeechOPS and instructor acceptance completed.

## 11. Troubleshooting

| Symptom | Investigation |
|---|---|
| Ingress or Kong CRD rejected | Confirm the approved KIC version, class and watched namespaces; do not disable admission or install another gateway. |
| 404 for every case | Exact Host and path, KIC ingress class, route sync, prefix stripping, conflicting routes. |
| TLS handshake failure | Approved CA hash, SAN hostname, certificate chain/time, HTTPS port, KIC cert/SNI sync. Never turn off verification. |
| All valid keys rejected | Exact Consumer username and Secret name/namespace, KIC credential label, KIC sync and version. Don't print values. |
| Invalid credential returns 200 | Route/plugin attachment, global plugins or anonymous fallback. Stop and correct. |
| Valid credentials produce incorrect identity | Inspect version-specific key-auth header behavior and plugin ordering, without exposing headers. Stop; do not change expected identity to accept attacker input. |
| Old key accepted | Secret reference replaced? KIC propagation? Wrong gateway instance? Stop and correct. |
| Status 502/503 | Kong upstream endpoints and service port, backend readiness, network policies. |
| No matching receipt | Backend Pod UID, trace propagation, log completeness and exact probe result. |

## 12. Handoff

Keep both kingdoms. Keep only the approved private Falcon/Lindworm routes, TLS Secret, three active credential objects and Consumers for the staged follow-up. Do not expose them publicly. Remove the observation endpoint and its supporting resources explicitly. Gate 04 adds standalone runtime OPA in `policy-system` without changing authorization behavior at edge yet. Gate 09 explicitly removes the legacy direct routes before protected PEP integration. If the instructor cannot guarantee continued isolation, remove the direct routes now and record an approved restoration plan rather than leaving a bypass reachable.

References: [Kong KIC key authentication](https://developer.konghq.com/kubernetes-ingress-controller/get-started/key-authentication/), [Kong key-auth plugin](https://developer.konghq.com/plugins/key-auth/), [KIC annotations](https://developer.konghq.com/kubernetes-ingress-controller/reference/annotations/), [KIC credential label migration](https://developer.konghq.com/kubernetes-ingress-controller/migrate/credential-kongcredtype-label/).

## 13. Jira work breakdown

All six stories belong to [KONG-4](https://theowaf.atlassian.net/browse/KONG-4).

| Story | Deliverable |
|---|---|
| [KONG-25](https://theowaf.atlassian.net/browse/KONG-25) | Private Kong and TLS prerequisites |
| [KONG-26](https://theowaf.atlassian.net/browse/KONG-26) | Three protected Consumers |
| [KONG-27](https://theowaf.atlassian.net/browse/KONG-27) | Isolated authN-only routes and observer |
| [KONG-28](https://theowaf.atlassian.net/browse/KONG-28) | Credential/identity tests and authorization gap |
| [KONG-29](https://theowaf.atlassian.net/browse/KONG-29) | Chewbacca rotation and old-key rejection |
| [KONG-30](https://theowaf.atlassian.net/browse/KONG-30) | Evidence, SpeechOPS and Gate 04 handoff |

Do not close stories based on delivery of this lab package. Implement and verify against the acceptance criteria.
