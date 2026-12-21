# Project 10 — Gate 06: OAuth and Identity Federation

Epic KONG-61. GKE active; Vertex Gemini remains the AI provider, Bedrock Claude optional later. No LLM participates in the authentication decision.

## 1. Why this matters

Gate04 authenticated the AI client to NGINX. Gate05 authenticated NGINX to MCP over an independent TLS session. Now imagine the student has a valid certificate, but the company has revoked the student's application access, or a different application's bearer token is presented. Encryption and a valid certificate alone cannot answer which application has permission to use this API.

Gate06 adds a private authorization server (Keycloak). The AI client obtains an OAuth 2.0 access token using the client credentials grant, then presents both the access token and its client certificate to the gateway. MCP accepts the request only after its trusted gateway peer, the forwarded verified certificate identity, and the token identity all agree.

A useful analogy: the certificate proves which company device arrived. The access token is a time-limited permission slip for one resource. A valid permission slip issued to a different device is not accepted.

## 2. Architecture

```mermaid
flowchart LR
    A[AI client / probe] -->|HTTPS client credentials| K[Keycloak issuer]
    K -->|Signed access token| A
    A -->|mTLS + Bearer: 443| G[NGINX gateway]
    G -->|Independent mTLS + allowlisted bearer: 8443| M[MCP: token and SAN mapping]
    M -->|HTTPS: fixed JWKS endpoint| K
    M -->|Private simulation| F[Falcon]
    M -->|Private simulation| L[Lindworm]
    P[OpenBao PKI] -.->|Separate leaf credentials| A
    P -.-> G
    P -.-> M
    P -.-> K
```

| Component | Namespace | Purpose |
|---|---|---|
| Keycloak | p10-identity | Issue signed short-lived OAuth access tokens; publish public JWKS |
| AI client | p10-security-testing | Request token, establish mTLS, invoke SDK |
| NGINX | p10-mcp-gateway | Verify edge client, strip spoofed headers, forward explicit bearer and verified identity over upstream mTLS |
| MCP | p10-mcp | Verify actual gateway TLS peer, strict certificate identity, validate JWT, match enrollment mapping before dispatch |
| Falcon / Lindworm | p10-falcon / p10-lindworm | Unchanged private simulation services |
| OpenBao | p10-pki | Prior signing authority; operator-only CSR issuance |

No public services; Keycloak ClusterIP port 8443, gateway 443, MCP 8443. Keycloak API and JWKS are TLS-protected using a dedicated server certificate. No client Secret or signing private key is sent to MCP or NGINX. The backend simulation paths remain private HTTP.

## 3. Concepts

- OAuth 2.0 is an authorization framework. An access token represents permission to access a resource; JWT is a token format, not OAuth itself.
- OpenID Connect adds identity/authentication features to OAuth; ID tokens are for the client, not substitutes for API access tokens. This machine-to-machine lab uses client credentials from an OIDC-capable issuer, no browser login or password grant.
- Identity federation: a resource trusts a configured issuer's signed claims instead of maintaining its own user passwords. Entra ID is an optional issuer pattern in ENTRA_EXTENSION.md, not configured in the active lab.
- JWKS is the public signing-key set. The verifier obtains it through the fixed HTTPS endpoint; never accept a URL, public key or algorithm selected by an untrusted token. A static in-memory keyset is used for this short exercise; unknown key IDs deny. Review and restart safely for key changes; production needs bounded refresh and issuer availability planning.
- Gate06 performs **certificate/token identity mapping**, not RFC 8705 sender-constrained tokens. We explicitly do not configure certificate-bound issuance or enforce cnf.x5t#S256. The bearer can be replayed during its lifetime if an attacker also controls the enrolled certificate/key or trusted gateway. Short lifespan helps but is not proof-of-possession. A cnf-bearing token is rejected by this lab rather than claiming unsupported semantics.

## 4. Authorization contract

Fixed issuer:
```
https://keycloak.p10-identity.svc.cluster.local:8443/realms/project10
```
Fixed runtime audience p10-mcp. Enrollment audience p10-enrollment is deliberately distinct and cannot invoke tools. Only mcp.invoke scope is accepted for MCP; no real enrollment endpoint implemented. Service-account tokens use a 45-second lifespan; verifier requires integer iat/exp and a maximum 60-second lifetime without clock skew leeway.

| Claim / control | Required |
|---|---|
| JWT algorithm | RS256 only and approved JWKS kid, RSA at least 2048 bits |
| iss | Exact configured realm issuer |
| aud | Exactly p10-mcp (string or singleton list); reject cross-audience |
| exp, iat, nbf when supplied | Expiry, issuance/time validation, bounded lifetime |
| typ | Bearer access token, not ID token |
| scope | mcp.invoke as an exact space-delimited scope |
| sub and azp | Exact explicitly enrolled pair |
| Certificate identity | CA-verified stable SAN, enrolled edge TLS serial/fingerprint, authenticated gateway peer |

Directory entries are created before issuance. The real token must contain the intended Keycloak service-account subject ID and client ID; if imported subjects differ, stop and review provisioning. Never auto-enroll from incoming claims.

| OAuth client | Directory SAN | Runtime scope / audience |
|---|---|---|
| p10-agent | agent.p10-security-testing.svc.cluster.local | mcp.invoke / p10-mcp |
| p10-other | other-agent.p10-security-testing.svc.cluster.local | mcp.invoke / p10-mcp |
| p10-enroll | not enrolled for MCP | enrollment.request / p10-enrollment |

The p10-other token is real and valid but maps to a different SAN. The probe presents it with the enrolled p10-agent certificate and attempts spoofing. It must get HTTP 403. This is a distinction between identity matching and cryptographic token binding. No per-tool policy or real backend mutation added; scope grants coarse simulated MCP access pending Gate07.

## 5. Prerequisites

- Gates 01–05 live PASS, SHA256 sidecars, exact configs and previous promotion cleanup. Only default deny, Gate02 and Gate05 permanent app policies remain.
- Gates 01–06 extracted as siblings in the same project root. Reuse Gate02 pinned Python/MCP image and Gate04 reviewed NGINX digest. Python 3.12, kubectl, gcloud, approved operator access, encrypted out-of-repo private directory.
- GKE Standard with network enforcement and Gate01 namespace quotas, DNS and service accounts. Same approved context and registry.
- Keycloak 26.8.3, review patch availability and image provenance. This is a single-replica disposable lab using dev-file mode, no public admin access or bootstrap administrator, no production DB/HA. The official image runs as nonroot UID/GID 1000, with writable root for startup augmentation (explicit lab exception) and ephemeral data; restricted Pod Security still applies. Production use optimized hardened image, external encrypted DB, HA, managed admin identity, revocation/refresh and appropriate backup.
- Existing compute/storage/registry costs; added Keycloak CPU/memory about 250m/512Mi requested and 1 CPU/1536Mi limited. No paid AI invocation or public load balancer.

## 6. Local tests and image preparation

From gate06:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r ../gate02/requirements.lock -r requirements.txt
python -m pip check
python -m unittest discover -s tests -v
export CTX='gke_PROJECT_LOCATION_CLUSTER' # edit to actual Gate01 context
kubectl config current-context
kubectl --context "$CTX" -n p10-pki get pods
kubectl --context "$CTX" -n p10-mcp get pods,svc
kubectl --context "$CTX" -n p10-mcp-gateway get pods,svc
```

Mirror approved official architecture-specific Keycloak digest (review release notes and scanner results, never deploy floating tag). Example:

```bash
export SOURCE='quay.io/keycloak/keycloak@sha256:REPLACE_WITH_REVIEWED_26_8_3_DIGEST'
export DEST='REGION-docker.pkg.dev/PROJECT/REPOSITORY/keycloak:26.8.3'
docker pull --platform linux/amd64 "$SOURCE"
docker tag "$SOURCE" "$DEST"
docker push "$DEST"
gcloud artifacts docker images describe "$DEST" --format=json
cp config/gate06.example.json config/gate06.local.json
python -c 'import secrets; print(secrets.token_hex(5))'
```

Edit local config with generated 10-hex run_id and actual approved registry digest, including @sha256. Use correct architecture for GKE nodes. Finish source-only Claude Code review now.

## 7. Prepare issuer realm (before cert issuance)

The generated realm import has real random client secrets, fixed random UUID subject IDs, explicit service accounts and audience/scope mappers. Keycloak receives the realm import as a Secret; the isolated probe receives client credentials separately. No password grant, browser flow, or admin account configured. Never print or commit these private files.

```bash
export PRIVATE=/secure/connected/project10-gate03 # change to your approved directory
export PUBLIC="$PRIVATE/public"
export IDENTITY="$PRIVATE/gate06-identity-$(date +%s)"
python scripts/prepare_identity.py --output "$IDENTITY"
```

The output includes project10-realm.json and clients.json (private), directory.json (public permitted identities). Verify intended mapping in directory.json only. If real subject IDs differ after Keycloak import, the test fails deliberately; instructor review actual service-account identity via a controlled administrative procedure, reconcile explicitly and regenerate approved mapping. Do not auto-enroll the token, bypass subject validation or introduce public admin access.

## 8. Fresh PKI leaves

Gate05 leaves expire. Issue six real distinct pairs (five used, other-peer retained only because Gate05's reusable certificate contract validates it; not mounted). The new Keycloak profile has exact SAN keycloak.p10-identity.svc.cluster.local and serverAuth.

In authorized separate terminal using actual OpenBao Pod name:

```bash
kubectl --context "$CTX" -n p10-pki port-forward --address 127.0.0.1 pod/ACTUAL_OPENBAO_POD 18200:8200
```

Then in Gate06 terminal:

```bash
export LEAVES="$PRIVATE/gate06-leaves-$(date +%s)"
python scripts/issue_gate06.py \
  --gate03-config ../gate03/config/gate03.local.json \
  --gate03-report ../gate03/evidence/live.json \
  --public "$PUBLIC" --bootstrap-ca "$PUBLIC/bootstrap-root.crt" \
  --listener-cert "$PRIVATE/listener/listener.crt" --output "$LEAVES"
```

Type ISSUE-GATE06 only after review. Authorized operator token via getpass; scoped ephemeral signing tokens revoked. Leaves from Gate03 trust, P-384 ECDSA, 30-minute TTL. Separate Gate06 signing role/ACL exact profile. Stop port-forward. All deployment and live tests before expiry. Later Gate08 automates individual keys and cert renewal.

## 9. Render guarded resources

```bash
COMMON=(
  --gate01-config ../gate01/config/gate01.local.json --gate01-report ../gate01/evidence/live.json
  --gate02-config ../gate02/config/gate02.local.json --gate02-report ../gate02/evidence/live.json
  --gate03-config ../gate03/config/gate03.local.json --gate03-report ../gate03/evidence/live.json
  --gate04-config ../gate04/config/gate04.local.json --gate04-report ../gate04/evidence/live.json
  --gate05-config ../gate05/config/gate05.local.json --gate05-report ../gate05/evidence/live.json
  --config config/gate06.local.json --public "$PUBLIC" --leaves "$LEAVES" --directory "$IDENTITY/directory.json"
)
python scripts/render_gate06.py "${COMMON[@]}" --output rendered
```

Change example evidence paths to actual files. Render checks Gate01 preflight, exact prior policy inventory, predecessor report integrity, existing app/image/PKI state, local cert contracts and at least 15 minutes remaining. No credentials in generated manifests. Review every JSON List before apply. No automatic rollback to bypass OAuth or TLS.

## 10. Create scoped credential Secrets

No command tracing or kubectl get secret -o yaml. Authorized operator only.

```bash
set -e
kubectl --context "$CTX" -n p10-identity create secret generic p10-gate06-realm --from-file=project10-realm.json="$IDENTITY/project10-realm.json"
kubectl --context "$CTX" -n p10-security-testing create secret generic p10-gate06-client-credentials --from-file=clients.json="$IDENTITY/clients.json"
kubectl --context "$CTX" -n p10-identity create secret tls p10-gate06-keycloak-tls --cert="$LEAVES/keycloak-chain.crt" --key="$LEAVES/keycloak.key"
kubectl --context "$CTX" -n p10-mcp-gateway create secret tls p10-gate06-edge-server --cert="$LEAVES/gateway-chain.crt" --key="$LEAVES/gateway.key"
kubectl --context "$CTX" -n p10-mcp-gateway create secret tls p10-gate06-upstream-client --cert="$LEAVES/upstream-client-chain.crt" --key="$LEAVES/upstream-client.key"
kubectl --context "$CTX" -n p10-mcp create secret tls p10-gate06-mcp-server --cert="$LEAVES/mcp-server-chain.crt" --key="$LEAVES/mcp-server.key"
kubectl --context "$CTX" -n p10-security-testing create secret tls p10-gate06-ai-client --cert="$LEAVES/client-chain.crt" --key="$LEAVES/client.key"
```

Each chain is leaf then intermediate. Private material in distinct Secret namespace, read-only mounts. RBAC prevents ordinary users from reading Secrets or mounting arbitrary workloads; configure encrypted storage and approved admin access. Keycloak realm includes credentials and is NOT a ConfigMap.

## 11. Install issuer and upgrade MCP/gateway

```bash
kubectl --context "$CTX" apply -f rendered/00-config.json
kubectl --context "$CTX" apply -f rendered/01-issuer-policies.json
kubectl --context "$CTX" apply -f rendered/02-keycloak.json
kubectl --context "$CTX" -n p10-identity rollout status deploy/keycloak --timeout=300s
kubectl --context "$CTX" -n p10-identity get pods,svc
kubectl --context "$CTX" -n p10-identity exec deployment/keycloak -- /opt/keycloak/bin/kc.sh --version
kubectl --context "$CTX" apply -f rendered/03-mcp.json
kubectl --context "$CTX" -n p10-mcp rollout status deploy/mcp-server --timeout=120s
kubectl --context "$CTX" apply -f rendered/04-gateway.json
kubectl --context "$CTX" -n p10-mcp-gateway rollout status deploy/mcp-gateway --timeout=120s
kubectl --context "$CTX" -n p10-mcp-gateway exec deploy/mcp-gateway -- /usr/sbin/nginx -t -c /etc/p10/config/nginx.conf
```

The issuer serves HTTPS only and realm signing keys are contained inside Keycloak. MCP startup must load bounded JWKS from the fixed issuer with verified hostname/CA/TLS1.3. Missing/invalid key set -> no listener. Startup TCP readiness is not token validation. No external ingress, no HTTP, no token in URL. Existing Gate05 two permanent app rules are retained unchanged. MCP has separate limited egress only to Keycloak 8443, not internet.

After successful rollouts remove retired Gate05 credential/config names (not policy):

```bash
kubectl --context "$CTX" -n p10-mcp-gateway delete secret p10-gate05-edge-server p10-gate05-upstream-client
kubectl --context "$CTX" -n p10-mcp-gateway delete configmap p10-gate05-nginx p10-gate05-gw-trust
kubectl --context "$CTX" -n p10-mcp delete secret p10-gate05-mcp-server
kubectl --context "$CTX" -n p10-mcp delete configmap p10-gate05-mcp-code p10-gate05-mcp-public
```

## 12. Live testing

```bash
RUN_ID=$(python -c 'import json; print(json.load(open("config/gate06.local.json"))["run_id"])')
NS=p10-security-testing
kubectl --context "$CTX" apply -f rendered/05-probe-policy.json
kubectl --context "$CTX" apply -f rendered/06-exercise.json
kubectl --context "$CTX" -n "$NS" wait --for=condition=complete "job/p10-gate06-exercise-$RUN_ID" --timeout=240s
kubectl --context "$CTX" -n "$NS" logs "job/p10-gate06-exercise-$RUN_ID"
kubectl --context "$CTX" apply -f rendered/07-after.json
kubectl --context "$CTX" -n "$NS" wait --for=condition=complete "job/p10-gate06-after-$RUN_ID" --timeout=240s
kubectl --context "$CTX" -n "$NS" logs "job/p10-gate06-after-$RUN_ID"
```

The Jobs obtain actual OAuth tokens from Keycloak over verified TLS, then make actual MCP SDK calls. They never print the tokens. First Job proves positive, negatively tests, waits for a real signed token to expire, then tests it. Second Job obtains a fresh valid token and repeats success. Four real read-only receipts total. Direct MCP TCP path must be denied each time; no direct bypass rule is added.

| Case | Expected |
|---|---|
| Legitimate cert + correct access token | 200, two real read-only MCP SDK tool calls |
| Missing bearer | 401 / missing_token |
| Malformed JWT | 401 / malformed_token |
| Corrupted signature of actual issued token | 401 / bad_signature |
| Real enrollment token | 401 / wrong_audience |
| Real token not requesting optional mcp.invoke scope | 403 / missing_scope |
| Real other actor token + enrolled agent cert | 403 / certificate_token_mismatch |
| Actual expired token | 401 / expired_token |
| Fresh valid bearer with no client certificate | 403 edge, never reaches MCP |
| Forged forwarded headers | Stripped; correct identity still accepted for true pair |
| Fresh valid token after expiry failure | 200, two more SDK tool calls |

Wrong issuer, algorithm confusion, unknown key, mismatched subject, future time, multi-audience token and unsupported cnf are also tested locally with signed isolated test fixtures. Those are not claims of real Keycloak-generated tokens. A 403 from a network timeout is not accepted.

## 13. Live independent validation

```bash
python scripts/validate_gate06.py "${COMMON[@]}" --report evidence/live.json
```

Fresh filename for each run. Verifier checks exact running pods, image digests in manifests, versions, public configuration, narrow policy inventory and Secret names only; actual Jobs and their ordering, CA/leaf fingerprints, JWKS hash and precise OAuth denials. Four gateway IDs join OAuth allow decision, upstream verified peer, MCP receipt and original backend event. Seven OAuth denial IDs cannot have an upstream application or tool receipt; no-cert request never forwards to upstream. Evidence is SHA256 hashed (integrity against known digest; not independently signed attestation).

Illustrative sanitized record only:

```json
{"event":"oauth_decision","gateway_request_id":"GENERATED_ID","decision":"deny","reason":"certificate_token_mismatch","status":403,"peer_sha256":"PUBLIC_FINGERPRINT","client_cert_sha256":"PUBLIC_FINGERPRINT"}
```

No bearer, secret, raw claim body, authorization header or tool payload in the report. Protect even public identifiers/logs. No AI declares PASS. Future Guardian agents can monitor sanitized reason counts using LangGraph state and Vertex Gemini analysis while deterministic validation stays outside the model.

## 14. Troubleshooting

| Symptom | Investigate |
|---|---|
| Keycloak CrashLoop | Actual image version, startup logs, resource limits, writable ephemeral path, TLS chain/key, realm import; no public HTTP workaround |
| MCP CrashLoop | Keycloak ready, fixed issuer DNS, TLS trust/SAN, exact JWKS endpoint, permitted 8443 path |
| 401 wrong audience | Token intended resource is wrong; enrollment token never used for tool API |
| 401 expired / future claims | Clock synchronization and token time; request fresh token, do not disable expiry |
| 403 missing scope | Request optional mcp.invoke using correct client |
| 403 certificate_token_mismatch | Approved subject/client-to-SAN directory, actual CA-verified edge cert, prior binding; no header override |
| Subject IDs from import mismatch | Instructor review correct Keycloak service-account identity; fail closed, do not learn claim from untrusted request |
| 403 no certificate | Supply actual cert plus token; do not turn off mTLS |
| 502 | Existing upstream TLS/DNS and policy checks; no HTTP fallback |
| Keyset changes | Static exercise state; stop and rerun reviewed issuer/key enrollment; no accepting untrusted keys |

## 15. Definition of Done

- All prior Gates PASS and promoted; fresh certs from exact PKI profiles.
- Private HTTPS Keycloak and constrained service accounts; expected issuer and audience. Gate05 dual mTLS preserved.
- Independent signature/expiry/scope/issuer validation and subject-to-SAN mapping; no claims of RFC8705 token binding.
- Four actual tool trace chains and eight exact denials live validated; no secrets in evidence. Review SHA256 report, SpeechOPS mock interview, Claude Code source review and Jira stories.
- Perform cleanup/promotion. Keep Jira stories open until instructor signoff.

## 16. Sources and limits

- Keycloak 26.8.3 release: https://www.keycloak.org/2026/12/keycloak-2683-released
- Containers: https://www.keycloak.org/server/containers
- Realm imports: https://www.keycloak.org/server/importExport
- Hostname configuration: https://www.keycloak.org/server/hostname
- Server administration: https://www.keycloak.org/docs/26.8.0/server_admin/
- PyJWT: https://pyjwt.readthedocs.io/en/stable/
- RFC 8705: https://datatracker.ietf.org/doc/html/rfc8705
- Entra access tokens: https://learn.microsoft.com/entra/identity-platform/access-tokens

This private client-credentials exercise is not a full generic remote MCP OAuth authorization server integration (no MCP protected-resource metadata or interactive authorization discovery/client registration). No Entra deployment, revocation/introspection, JWKS refresh, RFC8705 PoP, real enrollment API or production compliance asserted. Keycloak runtime, NGINX and GKE were not available locally; live realm import/actual TLS/NetworkPolicy acceptance is mandatory. Keycloak dev-file is disposable, not production. The pinned native Uvicorn adapter inherited from Gate05 needs regression tests for upgrades.
