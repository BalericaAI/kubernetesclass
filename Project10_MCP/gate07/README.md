# Project 10 — Gate 07: Deterministic MCP Authorization

Epic KONG-62. GKE active, Vertex AI Gemini remains the default model, Bedrock Claude optional. The authorization system does not call either model. Gate08 will address short-lived certificate rotation.

## 1. Why the company needs this

Gate04 taught us to encrypt and authenticate the connection. Gate05 authenticated NGINX to MCP, too. Gate06 validated an actual OAuth token and matched it to an enrolled certificate identity.

Now both Falcon and Lindworm are protected by the same MCP server. Imagine that a legitimate application from Falcon asks Claude or Gemini to read Lindworm's data. Its certificate is valid, its token is valid, and the MCP tool exists. Should the request be approved? **No.**

Authentication asks, "Who are you?" Authorization asks, "What may you do, to which resource, and under what conditions?"

In this lab, that answer is made by ordinary deterministic code and Open Policy Agent (OPA), not an LLM. AI can suggest an action, but it cannot grant itself permission to perform one. This is an introduction to a Deterministic Governance Core (DGC) applied to a real MCP tool boundary.

## 2. Architecture

```mermaid
flowchart LR
  A["AI client: approved Falcon identity"] -->|"mTLS + OAuth"| G["NGINX gateway"]
  B["AI client: approved Lindworm identity"] -->|"mTLS + OAuth"| G
  A -->|"HTTPS token request"| K["Keycloak"]
  B -->|"HTTPS token request"| K
  G -->|"Independent mTLS + verified identity + bearer"| M["MCP server: Pydantic PEP"]
  M -->|"Fixed TLS JWKS endpoint"| K
  M -->|"Separate mTLS: typed policy input"| O["OPA: PDP"]
  O -->|"Exact grant or deny"| M
  M -->|"Explicit allow only"| F["Falcon simulated API"]
  M -->|"Explicit allow only"| L["Lindworm simulated API"]
  M -->|"Sanitized audit events"| E["Gate07 evidence validator"]
  P["OpenBao PKI"] -.->|"Distinct credential pairs"| G
  P -.-> M
  P -.-> O
```

| Namespace | Workload | Role |
|---|---|---|
| p10-mcp-gateway | NGINX | Gate06 edge and upstream TLS; exact enrolled client records |
| p10-mcp | MCP | Verify actual trusted gateway peer, OAuth binding, validate arguments, enforce policy decision (PEP) |
| p10-policy-system | OPA | Policy Decision Point (PDP), separate private service port 8443 |
| p10-identity | Keycloak | Same existing realm, OAuth tokens; public JWKS over HTTPS |
| p10-falcon / p10-lindworm | Existing simulated APIs | Permit only private MCP-to-backend routes; unchanged |
| p10-pki | OpenBao | Independent keys and exact certificate profiles |
| p10-security-testing | Temporary probe Jobs | Real credentials for two test identities, negative tests, logs |

Keep all services ClusterIP. No public LB, no OAuth policy bypass, no token in backend requests. Gate02 simulated backend hop remains private HTTP, not end-to-end encrypted to the backend.

## 3. The security decision

A Policy Enforcement Point (PEP) is where the application actually prevents the action. A Policy Decision Point (PDP) answers whether the identity may perform it. OPA is the PDP. Pydantic validates the policy request and response. The MCP dispatcher is the PEP.

Order:
1. Gateway authenticates edge cert, resolves exact certificate issuer/subject/serial, strips inbound identity headers, forwards verified metadata and explicit bearer.
2. MCP verifies native upstream TLS peer, client registration, token signature, issuer, audience, time, scope and exact client/subject-to-SAN binding.
3. MCP validates tool arguments. The trusted context supplies the principal; user-provided principal, role and unknown fields are rejected. Only normalized resource identifiers go to OPA; note values do not.
4. MCP asks OPA about one exact call. OPA evaluates the reviewed default-deny policy and explicit principal/tool/resource grants.
5. MCP validates the strict response (boolean, exact decision ID, catalog hash). Only boolean true allows one backend dispatch. Missing decision, malformed or oversized output, timeout, TLS/HTTP failure: deny. No cached grants and no retries.
6. MCP records the decision and, only if allowed, a correlated dispatch and simulation receipt.

MCP tool discovery is intentionally unchanged and includes all five tools. Discovery is not permission to use them. Resource authorization is enforced again for every tool call.

### Permission matrix

| Tool/resource | p10-agent → Falcon | p10-agent → Lindworm | p10-other → Falcon | p10-other → Lindworm |
|---|---|---|---|---|
| Status | Allow | Deny | Deny | Allow |
| List services | Allow | Deny | Deny | Allow |
| Read mission | Allow | Deny | Deny | Deny |
| Read cargo | Allow | Deny | Deny | Allow |
| Write mission (synthetic note only) | Allow | Deny | Deny | Deny |
| Write cargo | Deny | Deny | Deny | Deny |
| Request restart api (synthetic counter only) | Deny | Deny | Deny | Deny |
| Request restart worker | Deny | Deny | Deny | Deny |

32 cases: 8 allow, 24 deny. Both clients are genuinely authenticated. The sole permitted write changes an in-memory toy note; no Kubernetes operation, real restart, sensitive customer data, or external write occurs. The lab has no automatic remediation.

### Policy input

Illustrative identifiers only, actual IDs generated by verified identity context:

```json
{
  "request_id": "33333333-3333-4333-8333-333333333333",
  "principal": {
    "client_id": "p10-agent",
    "subject": "11111111-1111-4111-8111-111111111111",
    "san": "agent.p10-security-testing.svc.cluster.local"
  },
  "tool": "read_kingdom_data",
  "resource": {"kingdom": "falcon", "kind": "note", "target": "mission"}
}
```

The PEP requests the fixed /v1/data/project10/authz/decision endpoint, with the input under the JSON input key. OPA checks the full enrolled principal, tool, resource and the client-specific exact grant. The response contains allow, request_id, revision. The revision is SHA256 of the canonical **catalog** (public directory and grants), not a signature on the entire policy or attestation of the OPA process. The validator separately compares the exact mounted Rego source, immutable ConfigMaps and reviewed image digest.

### Two levels of policy

- policies/system_authz.rego authorizes the OPA API itself. Require TLS client subject CN=mcp-policy-client.p10-mcp.svc.cluster.local, POST and the exact decision path; management/data writes and other paths denied.
- policies/authz.rego evaluates the application decision. Default deny, exact matches to policies/grants.json and Gate06 directory.
- Kubernetes NetworkPolicy restricts communication MCP→OPA; not a replacement for application permissions. OPA's TLS authentication uses the CA-verified subject, rather than pinning an individual client leaf. Only the authorized PKI profile must issue that identity. Python uses TLS 1.3, hostname/CA verification, a distinct PDP client keypair. OPA has a single HTTPS listener; no HTTP fallback.
- OPA is not Gatekeeper here: application tool authorization, not admission of Kubernetes resources.

## 4. Prerequisites

- Gates 01–06 extracted as siblings and live PASS with SHA256 sidecars, exact config and promotion cleanup. Same GKE context, approved Artifact Registry, private network enforcement, quotas, Gate01 namespaces and service accounts.
- Gate06 realm Secret must remain present, and original encrypted private Gate03 public CA directory plus Gate06 identity directory and clients.json must be securely available. Do NOT create a new directory of identities or learn them from token claims. Keycloak remains a disposable single-replica dev-file lab; certificate replacement restarts it and reloads the original realm. Its signing keyset may change; restart MCP after issuer is ready.
- Python 3.12, kubectl, gcloud, approved operator access, reviewed OPA v1.22.4 official image and matching CLI for local tests. Use current reviewed patched release if instructor updates pin and tests together; do not use floating tag.
- 30-minute real PKI leaves. Gate08 automates rotation. Finish deployment and validation within validity; do not disable expiry to make the lab pass.
- OPA adds 100m CPU/128Mi requested, 500m/256Mi limited. No new model invocation charge or public load balancer; usual GKE and storage/registry costs continue.

## 5. Local source and Rego tests

From gate07:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r ../gate02/requirements.lock -r requirements.txt
python -m pip check
python -m unittest discover -s tests -v
opa version
python scripts/generate_rego_tests.py --output rego-tests
opa check --strict rego-tests
opa test -v rego-tests
```

Use the official binary for your OS/architecture and verify the vendor release/checksum. 37 Rego tests (32 oracle cases, 2 malformed/unknown, 3 API-authz). The Python tests cover strict inputs, grant inventory, strict HTTP response contracts, simulated timeout or error, denial without dispatch, manifest boundaries and an actual local MCP TLS SDK test. These are not evidence that a real OPA process or GKE deployment works.

Read SPEECHOPS.md before deploying. Use Claude Code only in credential-free source copy (CLAUDE_CODE.md). Complete human review now.

## 6. Prepare OPA image and configuration

```bash
export CTX='gke_PROJECT_LOCATION_CLUSTER' # use Gate01 actual context
kubectl config current-context
kubectl --context "$CTX" -n p10-policy-system get sa,networkpolicy
kubectl --context "$CTX" -n p10-identity get deploy,svc
export SOURCE='docker.io/openpolicyagent/opa@sha256:REPLACE_WITH_REVIEWED_1_22_4_DIGEST'
export DEST='REGION-docker.pkg.dev/PROJECT/REPOSITORY/opa:1.22.4'
docker pull --platform linux/amd64 "$SOURCE"
docker tag "$SOURCE" "$DEST"
docker push "$DEST"
gcloud artifacts docker images describe "$DEST" --format=json
cp config/gate07.example.json config/gate07.local.json
python -c 'import secrets; print(secrets.token_hex(5))'
```

Review source release/security advisories and registry digest; correct architecture for your GKE node pool. Edit local JSON with generated 10-hex run_id and destination digest (not tag). Confirm predecessor reports match exact deployed lab.

## 7. Issue fresh PKI leaf pairs

Reuse Gate03 CA, same identities as Gate06, and add alternate client and PDP cert profiles. Nine independent pairs, eight mounted; the inherited other-peer fixture is not mounted. P-384 ECDSA, 30-minute TTL (not yet rotation).

```bash
export PRIVATE=/secure/connected/project10-gate03 # edit
export PUBLIC="$PRIVATE/public"
export IDENTITY="$PRIVATE/ACTUAL_GATE06_IDENTITY_DIRECTORY" # original Gate06 directory, credentials
export LEAVES="$PRIVATE/gate07-leaves-$(date +%s)"
```

Authorized separate terminal:

```bash
kubectl --context "$CTX" -n p10-pki port-forward --address 127.0.0.1 pod/ACTUAL_OPENBAO_POD 18200:8200
```

Back in gate07:

```bash
python scripts/issue_gate07.py \
  --gate03-config ../gate03/config/gate03.local.json \
  --gate03-report ../gate03/evidence/live.json \
  --public "$PUBLIC" --bootstrap-ca "$PUBLIC/bootstrap-root.crt" \
  --listener-cert "$PRIVATE/listener/listener.crt" --output "$LEAVES"
```

Type ISSUE-GATE07 only after profile review. Operator token requested with getpass, issue with ephemeral restricted tokens, revoke them. Never echo/commit keys, credentials, realm or config. Stop port-forward.

## 8. Render (preflight)

```bash
COMMON=(
  --gate01-config ../gate01/config/gate01.local.json --gate01-report ../gate01/evidence/live.json
  --gate02-config ../gate02/config/gate02.local.json --gate02-report ../gate02/evidence/live.json
  --gate03-config ../gate03/config/gate03.local.json --gate03-report ../gate03/evidence/live.json
  --gate04-config ../gate04/config/gate04.local.json --gate04-report ../gate04/evidence/live.json
  --gate05-config ../gate05/config/gate05.local.json --gate05-report ../gate05/evidence/live.json
  --gate06-config ../gate06/config/gate06.local.json --gate06-report ../gate06/evidence/live.json
  --config config/gate07.local.json --public "$PUBLIC" --leaves "$LEAVES" --directory "$IDENTITY/directory.json"
)
python scripts/render_gate07.py "${COMMON[@]}" --output rendered
```

Use actual live report paths. Preflight verifies linked evidence, directory hash, prior private policies and workloads, approved registry image existence, strong distinct certs and eligibility. Requires at least 15 minutes on leaves. Review generated JSON (valid Kubernetes manifests) before applying anything. All rendered ConfigMaps immutable. Do not apply whole directory at once: it contains the fault manifest and stage-specific Jobs.

## 9. Create scoped credential Secrets

Operator only. No shell tracing; never print Secret contents. Realm Secret retained, not replicated.

```bash
set -e
kubectl --context "$CTX" -n p10-security-testing create secret generic p10-gate07-client-credentials --from-file=clients.json="$IDENTITY/clients.json"
# namespace, secret name, leaf slug
while read -r ns name slug; do
  kubectl --context "$CTX" -n "$ns" create secret tls "$name" --cert="$LEAVES/$slug-chain.crt" --key="$LEAVES/$slug.key"
done <<'CERTS'
p10-identity p10-gate07-keycloak-tls keycloak
p10-mcp-gateway p10-gate07-edge-server gateway
p10-mcp-gateway p10-gate07-upstream-client upstream-client
p10-mcp p10-gate07-mcp-server mcp-server
p10-security-testing p10-gate07-ai-client client
p10-security-testing p10-gate07-other-client other-client
p10-policy-system p10-gate07-opa-tls opa
p10-mcp p10-gate07-pdp-client pdp-client
CERTS
```

## 10. Install policy decision point and upgrade transport

```bash
kubectl --context "$CTX" apply -f rendered/00-config.json
kubectl --context "$CTX" apply -f rendered/01-opa-policies.json
kubectl --context "$CTX" apply -f rendered/02-keycloak.json
kubectl --context "$CTX" -n p10-identity rollout status deployment/keycloak --timeout=300s
kubectl --context "$CTX" apply -f rendered/03-opa.json
kubectl --context "$CTX" -n p10-policy-system rollout status deployment/opa-pdp --timeout=120s
kubectl --context "$CTX" apply -f rendered/04-mcp.json
kubectl --context "$CTX" -n p10-mcp rollout status deployment/mcp-server --timeout=120s
kubectl --context "$CTX" apply -f rendered/05-gateway.json
kubectl --context "$CTX" -n p10-mcp-gateway rollout status deployment/mcp-gateway --timeout=120s
```

Keycloak re-imports the original explicit realm identity. If subject IDs differ, stop and reconcile with instructor; never bypass verified enrollment. Both client certs are enrolled in NGINX with exact issuer, subject, serial and stable identity; the private MCP verifies the expected forwarded fingerprint against the approved public leaf. No probe ingress until next step.

After successful rollout, remove ONLY retired Gate06 TLS/config names (the policies and realm stay):

```bash
kubectl --context "$CTX" -n p10-identity delete secret p10-gate06-keycloak-tls
kubectl --context "$CTX" -n p10-mcp-gateway delete secret p10-gate06-edge-server p10-gate06-upstream-client
kubectl --context "$CTX" -n p10-mcp-gateway delete configmap p10-gate06-nginx p10-gate06-gw-trust
kubectl --context "$CTX" -n p10-mcp delete secret p10-gate06-mcp-server
kubectl --context "$CTX" -n p10-mcp delete configmap p10-gate06-mcp-code p10-gate06-mcp-public
```

## 11. Exercise the policy matrix and failure paths

Isolated class cluster only. Deliberate PDP outage interrupts tool access; never perform this in production. Keep MCP/gateway/backend/issuer pods unchanged during all tests. Do not run additional clients concurrently; exact dispatch inventory is checked. Review time remaining on all certificates.

```bash
RUN_ID=$(python -c 'import json; print(json.load(open("config/gate07.local.json"))["run_id"])')
NS=p10-security-testing
PNS=p10-policy-system
kubectl --context "$CTX" apply -f rendered/06-probe-policy.json
run_job() {
  kubectl --context "$CTX" apply -f "rendered/$1-$2.json" &&
  kubectl --context "$CTX" -n "$NS" wait --for=condition=complete "job/p10-gate07-$2-$RUN_ID" --timeout=360s &&
  kubectl --context "$CTX" -n "$NS" logs "job/p10-gate07-$2-$RUN_ID"
}
run_job 07 matrix
```

Each case obtains a fresh real OAuth token and performs a real MCP SDK request through the gateway. Both client credentials used; 8 successes, 24 authorization errors, one cross-token HTTP 403; direct MCP and OPA network paths denied. Identity headers are intentionally spoofed by the probe; the approved gateway rewrites them.

**Fault 1 — OPA unavailable.** Operator deliberately scales only the lab PDP to zero; wait for pod termination. Confirm no endpoints before running the job. The tool call must return POLICY_UNAVAILABLE, never a backend receipt.

```bash
kubectl --context "$CTX" -n "$PNS" scale deployment/opa-pdp --replicas=0
kubectl --context "$CTX" -n "$PNS" wait --for=delete pod -l p10-gate07-role=pdp --timeout=120s
kubectl --context "$CTX" -n "$PNS" get endpointslice -l kubernetes.io/service-name=opa-pdp
run_job 08 unavailable
```

**Fault 2 — Malformed decision.** An isolated immutable test policy returns a string "true" rather than a strict Boolean and omits required fields. It is never valid permission. The PEP must deny. Bring up the fault deployment, observe the outcome, and restore reviewed policy immediately.

```bash
kubectl --context "$CTX" apply -f rendered/fault-malformed.json
kubectl --context "$CTX" -n "$PNS" rollout status deployment/opa-pdp --timeout=120s
run_job 09 malformed
kubectl --context "$CTX" apply -f rendered/03-opa.json
kubectl --context "$CTX" -n "$PNS" rollout status deployment/opa-pdp --timeout=120s
run_job 10 after
```

If a command or job fails, stop, restore the reviewed OPA deployment, remove temporary probe policies and follow cleanup.md. Do not substitute a policy allowing everything. Fault config remains solely for validation, then is deleted.

Interpret results:
- Valid but disallowed tool: **HTTP 200, MCP tool isError=true**, POLICY_DENIED with decision ID. HTTP transport succeeded; action denied by application.
- Unavailable/malformed PDP: same tool error envelope, POLICY_UNAVAILABLE with decision ID, audit reason distinguishes failure.
- Wrong certificate/token pair: HTTP 403 before tool policy.
- Positive tool: structured simulation receipt.
- TCP isolation checked while the OPA service is available; unavailable phase skips direct OPA TCP negative test to avoid mistaking missing endpoints for policy enforcement.

## 12. Independent read-only validation

```bash
python scripts/validate_gate07.py "${COMMON[@]}" --report evidence/live.json
```

Validator regenerates exact expected workloads and public configs, checks restricted policy sets, runtime versions and running Pods, named Secret inventory without reading Secret values, ordered real jobs within cert windows. An additional read-only exec from the MCP pod checks actual OPA decision access, refusal of its management-read API and rejection of a request without a client certificate; it performs no tool dispatch. For each actual tool call: match gateway request ID to verified OAuth/TLS context, policy decision ID, catalog revision and resource. For allowed calls join dispatch + MCP receipt + original simulated backend event. Denial IDs must have neither policy dispatch nor receipt; exact complete observed MCP dispatch set must equal allowed receipts. This is bounded evidence within the isolated measurement window, not proof of all possible hidden traffic.

Expected live inventory: 35 tool calls = 32 matrix + 2 failure + 1 recovery; 9 allowed and 26 denied, plus 1 cross-token rejection. Correlation must be exact, not merely HTTP status. No bearer, private key, JWT body, note payload or client secrets in evidence. SHA256 sidecar demonstrates integrity against a known hash, not independent signed attestation. Student retains the report and hash for one year per class evidence policy (production retention according to company policy).

Illustrative record:

```json
{"event":"policy_decision","allow":false,"reason":"default_deny","oauth_client":"p10-agent","tool":"read_kingdom_data","resource":{"kingdom":"lindworm","kind":"note","target":"cargo"},"decision_id":"GENERATED_UUID","gateway_request_id":"GENERATED_ID","policy_revision":"CATALOG_SHA256"}
```

## 13. Troubleshooting

| Symptom | Diagnose |
|---|---|
| Correct cert + token, POLICY_DENIED | Check exact subject, tool and resource grant; don't add wildcard |
| POLICY_UNAVAILABLE | OPA Pod/endpoints, TLS chain/hostname, timeouts, API authorization, response fields/revision |
| Wrong subject / 403 | Gate06 issuer and directory mapping; verify real edge cert and native upstream binding |
| OPA startup errors | Pin reviewed runtime, verify Rego locally, volume permissions, TLS secret names, exact CLI flags |
| Fault job unexpectedly succeeds | Stop/contain; inspect PEP for cache or alternate dispatch path |
| Logs missing / extra dispatches | Do not manufacture PASS. Rerun clean isolated exercise with fresh certs, preserved evidence |
| Expired certificate | Re-issue independent pairs after review; no SSL verification bypass |

## 14. Definition of Done

- Gate06 evidence chain verified, both identities enrolled and tightly scoped.
- All 37 Rego tests pass using official OPA; Python tests pass.
- Live 32-case matrix, failure injection, recovery, OAuth mismatch and direct path denials pass; 35 decisions correlated and exact observed dispatch counts.
- Student explains PEP vs PDP, default deny and application-layer errors without AI help; completes Claude Code review and a new grant + regression tests in a separate sandbox.
- Preserve sanitized artifacts, clean temporary Jobs and rules; Gate07 promotion retains OPA and operational credentials. Jira remains open until instructor confirms live acceptance.

## 15. References / limits

- OPA security: https://www.openpolicyagent.org/docs/security
- OPA REST API: https://www.openpolicyagent.org/docs/rest-api
- OPA policy testing: https://www.openpolicyagent.org/docs/policy-testing
- OPA releases: https://github.com/open-policy-agent/opa/releases/tag/v1.22.4
- MCP specification: https://modelcontextprotocol.io/specification/2025-11-25
- Pydantic: https://docs.pydantic.dev/latest/

This lab is a minimal static DGC boundary. OPA single replica, synchronous policy calls and deliberately strict fail-closed availability tradeoff. A catalog revision is not cryptographic proof of policy execution; hardened production needs protected deployment pipeline, signed bundles, HA, revocation lifecycle, credential rotation, structured durable logs and RBAC admission controls. No real OPA runtime or GKE was accessible locally when authored. Execute local Rego and live acceptance before promotion. Gate08 will automate certificate renewal/key regeneration; subsequent gates can integrate LangGraph and AI monitors that never replace this control.
