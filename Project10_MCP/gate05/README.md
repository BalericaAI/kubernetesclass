# Project 10 — Gate 05: Trusted Upstream Communication

Epic: KONG-60. Prerequisites: Gates 01–04 live PASS and promoted. GKE active; Vertex Gemini remains the Project 10 AI provider. Bedrock Claude is optional later. No model or agent is called in this gate; prove the security boundary deterministically first.

## 1. Why do we need this?

Gate04 authenticated the AI client at the gateway, but the gateway still contacted MCP over HTTP. If another workload reached MCP directly it could try to pretend to be the gateway. A Kubernetes namespace and an IP do not authenticate a workload.

Gate05 requires credentials on both sides of each TLS connection. NGINX authenticates the AI client, terminates that session and establishes an independent encrypted session as an MCP client. The MCP server authenticates the exact enrolled gateway upstream certificate directly from the actual TLS transport before accepting identity metadata. Think of two checkpoints: passing the first does not authorize access to the second building, which must independently verify the escort.

## 2. Architecture

```mermaid
flowchart LR
    A[AI client / test probe] -->|TLS 1.3 mutual auth: 443| G[NGINX gateway]
    G -->|Independent TLS 1.3 mutual auth: 8443| M[MCP and peer binding]
    M -->|Private HTTP simulation: 8080| F[Falcon]
    M -->|Private HTTP simulation: 8080| L[Lindworm]
    P[OpenBao PKI] -.->|Operator CSR signing| A
    P -.-> G
    P -.-> M
```

| Workload | Namespace | Service | Identity |
|---|---|---|---|
| AI client Job | p10-security-testing | none | clientAuth |
| Gateway | p10-mcp-gateway | ClusterIP 443 → 8443 | serverAuth edge, separate clientAuth upstream |
| MCP | p10-mcp | ClusterIP 8443 → 8443 | serverAuth |
| Falcon/Lindworm | p10-falcon / p10-lindworm | ClusterIP 8080 | Gate02 simulation |
| OpenBao | p10-pki | ClusterIP 8200 | prior PKI |

The gateway decrypts and re-encrypts. This is two TLS sessions, not one end-to-end TLS session. The gateway is part of the trusted computing base. NetworkPolicy limits L3/L4 reachability, TLS authenticates and encrypts, MCP is application-layer traffic. Neither TLS nor NetworkPolicy grants permission to invoke individual tools. OAuth, DGC policy decisions and automated rotation are later gates.

## 3. Credential design

| File slug | Exact DNS SAN | Issuer | EKU |
|---|---|---|---|
| client | agent.p10-security-testing.svc.cluster.local | pki-client | clientAuth |
| gateway | mcp-gateway.p10-mcp-gateway.svc.cluster.local | pki-infra | serverAuth |
| upstream-client | gateway-upstream.p10-mcp-gateway.svc.cluster.local | pki-infra | clientAuth |
| mcp-server | mcp-server.p10-mcp.svc.cluster.local | pki-infra | serverAuth |
| other-peer | gateway-upstream.p10-mcp-gateway.svc.cluster.local | pki-infra | clientAuth |

The fifth certificate is intentional: same CA, same principal, correct EKU, distinct fresh key and fingerprint. It proves a valid PKI certificate is not automatically an enrolled peer. Never mount the approved upstream-client private key in a probe. All leaves have separate P-384 ECDSA keys, 30-minute bootstrap lifetime. Gate08 is the planned five-minute automated key/certificate rotation exercise. Short lifetime is not a fix for weak algorithms or compromised issuers. Exact enrollment pins require configuration rollout when reissuing.

## 4. Prerequisites

- Gate01–04 actual live PASS reports and SHA256 sidecars, same GKE context, prior promotion cleanup complete. Only the two permanent Gate04 and three Gate02 application network exceptions remain alongside default deny.
- Adjacent extracted directories gate01, gate02, gate03, gate04, gate05, with their real local configurations and evidence.
- Python 3.12, kubectl, gcloud, authorized OpenBao operator access, approved encrypted private storage outside repository.
- Existing pinned application and NGINX digest in approved Artifact Registry; integrated network policy enforcement, restrictive Pod Security, quota and DNS baseline. OpenBao initialized/unsealed with the previous persistent volume.
- No new cloud IAM grants, API keys, public Services or paid model invocations. Existing GKE, storage and registry costs continue.
- Instructor reviews controlled outage in dedicated lab. No rollback to plaintext.

## 5. Files

```text
gate05/
  config/gate05.example.json
  kubernetes/nginx.conf.template
  scripts/
    upstream_contracts.py   # strict Pydantic and PKI contract
    issue_gate05.py         # scoped OpenBao CSR issuance
    trusted_mcp.py          # native TLS peer identity and MCP wrapper
    gate05_common.py        # guard and manifest factories
    render_gate05.py        # guarded generation, no cluster writes
    upstream_probe.py       # real SDK and negative checks
    validate_gate05.py      # independent live validation and evidence
  tests/test_gate05.py
  README.md
  SPEECHOPS.md
  CLAUDE.md
  CLAUDE_CODE.md
  JIRA_STORIES.md
  LOCAL_VALIDATION.md
  cleanup.md
  evidence/
```

## 6. Test and prepare before issuing credentials

From gate05:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r ../gate02/requirements.lock -r requirements.txt
python -m pip check
python -m unittest discover -s tests -v
python -c 'import json,secrets; print(json.dumps({"run_id":secrets.token_hex(5)}))' > config/gate05.local.json
export CTX='gke_PROJECT_LOCATION_CLUSTER' # exact Gate01 context; edit
kubectl config current-context
kubectl --context "$CTX" get pods -n p10-pki
kubectl --context "$CTX" get pods -n p10-mcp
kubectl --context "$CTX" get pods -n p10-mcp-gateway
```

Confirm prior report filenames; examples assume evidence/live.json. Finish Claude Code review now. Do not begin issuance until ready for the timed exercise.

## 7. Issue fresh credentials

In a separate authorized terminal, use the actual OpenBao Pod name:

```bash
kubectl --context "$CTX" -n p10-pki port-forward --address 127.0.0.1 pod/ACTUAL_OPENBAO_POD 18200:8200
```

In Gate05 terminal, edit private directory from Gate03:

```bash
export PRIVATE=/secure/connected/project10-gate03
export PUBLIC="$PRIVATE/public"
export LEAVES="$PRIVATE/gate05-$(date +%s)"
python scripts/issue_gate05.py \
  --gate03-config ../gate03/config/gate03.local.json \
  --gate03-report ../gate03/evidence/live.json \
  --public "$PUBLIC" --bootstrap-ca "$PUBLIC/bootstrap-root.crt" \
  --listener-cert "$PRIVATE/listener/listener.crt" --output "$LEAVES"
```

The script verifies prior CA fingerprints and exact pinned OpenBao TLS listener. An authorized operator explicitly approves creation of two constrained roles/ACLs if absent; existing differences cause abort. Each signing uses a new locally generated key/CSR and scoped short-lived token which is revoked afterwards. Input token is prompted and not echoed. Stop port-forward after signing. Never give admin tokens or private keys to Claude Code.

## 8. Render and inspect

```bash
COMMON=(
  --gate01-config ../gate01/config/gate01.local.json --gate01-report ../gate01/evidence/live.json
  --gate02-config ../gate02/config/gate02.local.json --gate02-report ../gate02/evidence/live.json
  --gate03-config ../gate03/config/gate03.local.json --gate03-report ../gate03/evidence/live.json
  --gate04-config ../gate04/config/gate04.local.json --gate04-report ../gate04/evidence/live.json
  --config config/gate05.local.json --public "$PUBLIC" --leaves "$LEAVES"
)
python scripts/render_gate05.py "${COMMON[@]}" --output rendered
```

Read the generated JSON Lists (kubectl accepts them directly). They contain public certs/source, no private keys. Renderer checks prior evidence, policies, CA/leaf profiles, keys, freshness of at least 12 minutes and absence of stale Gate05 objects. Leave enough time to finish before expiry.

## 9. Install scoped Secrets

Only authorized operators create Secrets. No command tracing, Secret YAML or values in logs.

```bash
set -e
kubectl --context "$CTX" -n p10-mcp-gateway create secret tls p10-gate05-edge-server --cert="$LEAVES/gateway-chain.crt" --key="$LEAVES/gateway.key"
kubectl --context "$CTX" -n p10-mcp-gateway create secret tls p10-gate05-upstream-client --cert="$LEAVES/upstream-client-chain.crt" --key="$LEAVES/upstream-client.key"
kubectl --context "$CTX" -n p10-mcp create secret tls p10-gate05-mcp-server --cert="$LEAVES/mcp-server-chain.crt" --key="$LEAVES/mcp-server.key"
kubectl --context "$CTX" -n p10-security-testing create secret tls p10-gate05-ai-client --cert="$LEAVES/client-chain.crt" --key="$LEAVES/client.key"
kubectl --context "$CTX" -n p10-security-testing create secret tls p10-gate05-other-peer --cert="$LEAVES/other-peer-chain.crt" --key="$LEAVES/other-peer.key"
kubectl --context "$CTX" apply -f rendered/00-config.json
```

Secrets mounted read-only, nonroot UID/GID, fsGroup, no SA token. Namespace admins still have substantial power; do not broadly grant Pods/Secrets permissions. Use approved encryption at rest and access controls.

## 10. Controlled cutover (no plaintext fallback)

Remove plaintext rules before opening HTTPS. Upgrade existing services and Deployments in place with immutable selectors unchanged (Gate02 backend policies still match). Downtime expected.

```bash
kubectl --context "$CTX" -n p10-mcp-gateway delete networkpolicy gate04-gateway-egress
kubectl --context "$CTX" -n p10-mcp delete networkpolicy gate04-mcp-ingress
kubectl --context "$CTX" apply -f rendered/01-permanent.json
kubectl --context "$CTX" apply -f rendered/02-mcp.json
kubectl --context "$CTX" -n p10-mcp rollout status deployment/mcp-server --timeout=120s
kubectl --context "$CTX" apply -f rendered/03-gateway.json
kubectl --context "$CTX" -n p10-mcp-gateway rollout status deployment/mcp-gateway --timeout=120s
kubectl --context "$CTX" -n p10-mcp-gateway delete configmap p10-gate04-nginx p10-gate04-client-trust
kubectl --context "$CTX" -n p10-mcp-gateway delete secret p10-gate04-gateway-tls
kubectl --context "$CTX" -n p10-mcp get svc mcp-server
kubectl --context "$CTX" -n p10-mcp-gateway get svc mcp-gateway
kubectl --context "$CTX" -n p10-mcp-gateway exec deployment/mcp-gateway -- /usr/sbin/nginx -t -c /etc/p10/config/nginx.conf
```

Only MCP port 8443 remains. TCP readiness indicates listener existence, not certificate validity or successful tools.

## 11. Positive and negative tests

```bash
RUN_ID=$(python -c 'import json; print(json.load(open("config/gate05.local.json"))["run_id"])')
NS=p10-security-testing
kubectl --context "$CTX" apply -f rendered/04-client-policy.json
kubectl --context "$CTX" apply -f rendered/05-exercise.json
kubectl --context "$CTX" -n "$NS" wait --for=condition=complete "job/p10-gate05-exercise-$RUN_ID" --timeout=180s
kubectl --context "$CTX" -n "$NS" logs "job/p10-gate05-exercise-$RUN_ID"
```

Real SDK initializes, discovers five tools and performs two read-only calls. Deliberately forged client identity headers must be replaced by gateway-derived identity and request IDs. Ordinary client direct TCP to MCP must fail.

Temporarily permit only the isolated direct negative probe to MCP. The trap removes its narrow policies even on failure:

```bash
(
  set -e
  trap 'kubectl --context "$CTX" delete --ignore-not-found -f rendered/06-direct-policy.json' EXIT
  kubectl --context "$CTX" apply -f rendered/06-direct-policy.json
  kubectl --context "$CTX" apply -f rendered/07-direct.json
  kubectl --context "$CTX" -n "$NS" wait --for=condition=complete "job/p10-gate05-direct-$RUN_ID" --timeout=180s
  kubectl --context "$CTX" -n "$NS" logs "job/p10-gate05-direct-$RUN_ID"
)
kubectl --context "$CTX" -n p10-mcp get networkpolicy
kubectl --context "$CTX" -n "$NS" get networkpolicy
```

| Case | Expected |
|---|---|
| No certificate | Mandatory TLS client auth refuses HTTP. Explicit alert or verified server peer then closed connection; closure alone is not diagnostic. Correlate active TLS policy and bracketed positive tests. Timeout inconclusive. |
| AI client cert presented directly | Common root may validate chain, but MCP rejects unapproved fingerprint with 403 and generated deny ID. |
| Valid other-peer certificate with enrolled SAN | 403 and exact unapproved-peer denial event, no actual gateway key in Job. |
| Wrong SNI | TLS handshake rejected with explicit server SNI rejection log; client may see alert or EOF during handshake. |
| Spoofed headers through real gateway | Identity overwritten, legitimate read-only tool success, gateway-generated trace. |
| Legitimate client after bypass experiment | Both tools succeed, direct network path denied again. |

```bash
kubectl --context "$CTX" apply -f rendered/08-after.json
kubectl --context "$CTX" -n "$NS" wait --for=condition=complete "job/p10-gate05-after-$RUN_ID" --timeout=180s
kubectl --context "$CTX" -n "$NS" logs "job/p10-gate05-after-$RUN_ID"
```

## 12. Independent live evidence

```bash
python scripts/validate_gate05.py "${COMMON[@]}" --report evidence/live.json
```

Run before expiry. Validator checks the actual Kubernetes objects, current ready restricted pinned pods, exact network policy set, explicit absence of temporary bypass, named Secret inventory (no Secret values printed or stored), matched config, runtime NGINX version/syntax, job order, leaf validity and logs. Four unique gateway-generated request IDs must match MCP transport-peer logs and tool receipts, then original Gate02 dispatch/decision and backend receipts. Two denial IDs must match peer rejection events. Separate gateway IDs and backend receipt IDs.

Illustrative, not actual evidence:

```json
{"event":"upstream_request","gateway_request_id":"GENERATED_ID","client_identity":"agent.p10-security-testing.svc.cluster.local","client_serial":"PUBLIC_SERIAL","client_cert_sha256":"PUBLIC_FINGERPRINT","peer_sha256":"UPSTREAM_PEER_FINGERPRINT","tls":"TLSv1.3","status":200}
```

Report plus SHA256 sidecar establishes byte integrity against a known hash, not authenticity or regulatory certification. Retain reviewed evidence under access control. No AI-generated PASS. Later agents can consume sanitized events in a LangGraph incident workflow, using Vertex Gemini for analysis.

## 13. Troubleshooting

| Symptom | Check |
|---|---|
| 502 | MCP DNS and 8443, network rules, correct upstream CA/SNI/DNS SAN and cert EKU, time |
| 403 edge | Gate04 client issuer/subject/serial, certificate |
| 403 upstream | Actual enrolled peer fingerprint, forwarded Pydantic contract |
| CrashLoop | Pinned image/modules, read-only mounts, leaf/key pairing, permissions |
| TLS EOF | Not necessarily cert rejection; use logs, actual server policy, specific SNI evidence, bracketed successes |
| Expiry | Stop, issue distinct fresh keys, reviewed forward-only re-enrollment and rollout; never disable verification |
| Failure during cutover | Close temporary policy and isolate; preserve evidence, see cleanup.md |

## 14. Definition of Done

- Four independently issued operating credentials + distinct negative fixture, exact CA/SAN/EKU and distinct keys.
- Private TLS1.3 on both hops, no cleartext upstream fallback or public service.
- Header spoofing ineffective; direct access blocked by network and peer checks.
- All probe Jobs passed, direct policy removed, independent live PASS and hash.
- Student explains architecture verbally, completes Claude Code review and records sanitized evidence in Jira. Instructor reviews and promotes with cleanup.md.

## 15. References and limitations

- NGINX upstream TLS: https://nginx.org/en/docs/http/ngx_http_proxy_module.html
- NGINX SSL: https://nginx.org/en/docs/http/ngx_http_ssl_module.html
- Python SSL: https://docs.python.org/3/library/ssl.html
- Uvicorn settings: https://www.uvicorn.org/settings/
- MCP transport: https://modelcontextprotocol.io/specification/2025-11-25/basic/transports
- OpenBao PKI: https://openbao.org/docs/secrets/pki/
- NetworkPolicy: https://kubernetes.io/docs/concepts/services-networking/network-policies/

Native h11 protocol adapter is intentionally pinned to Uvicorn 0.52.1 and MCP 1.30.0. It is a classroom transport boundary, not a stable public Uvicorn extension API. Regression-test before upgrades; production evaluate maintained service mesh or first-class peer identity middleware, deployment signing, revocation, automated enrollment and expiry-aware readiness. Actual NGINX/OpenBao/GKE not tested in the local environment. MCP-to-simulation backend remains private HTTP. No per-tool authorization, CRL/OCSP enforcement or FedRAMP certification here.
