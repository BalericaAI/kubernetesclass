# Project 10 — Gate 10: Threat Modeling and Security Testing

Epic: [KONG-65](https://theowaf.atlassian.net/browse/KONG-65). GKE is active; Vertex/Gemini remains the approved inference provider. EKS and Bedrock/Claude are optional future parity. Claude Code is a development assistant, not a runtime identity or authorization authority.

## 1. The business problem

We have built nine gates. Now Security asks: "What happens when the agent gets it wrong, or someone tries to make it do something it should not do?"

A police report describes a crime. A threat model asks what could happen **before** the crime occurs, and what controls would prevent it. A security test then tries to prove those controls work. We want evidence, not simply a diagram claiming the environment is safe.

A properly authenticated Falcon agent still cannot control Lindworm. A permitted certificate does not automatically permit every tool. A good response from an AI model is not an authorization decision. The core principle: separate **identity, reachability, authorization and execution**.

## 2. Architecture and trust boundaries

```mermaid
flowchart LR
    A["Falcon / Lindworm agent"] -->|"B1: edge mTLS"| G["NGINX gateway"]
    A -->|"B2: client credentials"| I["Keycloak"]
    A -->|"B3: CSR only"| P["OpenBao PKI"]
    G -->|"B4: native upstream mTLS, forwarded leaf"| M["MCP server"]
    M -->|"B3: signed CRL"| P
    M -->|"B2: verified issuer / JWKS"| I
    M -->|"B5: structured policy input"| O["OPA / deterministic decision"]
    M -->|"B6: allow only"| F["Falcon"]
    M -->|"B6: allow only"| L["Lindworm"]
    A -. "Denied direct path" .-> F
    A -. "Denied direct path" .-> M
    M -->|"B7: sanitized IDs"| E["Audit / reviewer"]
    G --> E
    F --> E
    L --> E
    V["Vertex-only inference workload"] --> X["Gemini / approved API route"]
    V -. "No MCP credentials or route" .-> M
```

No new public endpoint, external target, cluster-wide permission, or model call is introduced. We deliberately keep live changes limited to a reviewed short-lived transport certificate refresh and two finite Jobs. No active mutation calls; simulated write/restart denial happens only in-process. No disruption of the operational PKI/OPA for testing. Do not perform this lab on a shared or production cluster.

## 3. Threat model and test strategy

Read `threat-model.md` before touching the cluster. The typed register in `config/threats.json` is the source of truth: threat, STRIDE, OWASP LLM 2025 mapping, boundary, control, owner, priority, test IDs and residual risk. Mapping is an educational interpretation, not a compliance certification. The student must distinguish:

- **Fixture**: actual Gate08 middleware, verifier, Pydantic tool schema and dispatcher, actual signed fixture certificates/JWT/CRL; injected peer and HTTP transports. Tests run in-process, no outbound network. Mock PDP, PKI, adapter and backend transport. Real synthetic backend ASGI code. No real model, gateway, network or MCP SDK protocol negotiation.
- **Fresh live**: real GKE deployment inventory, endpoint snapshots, two per-actor Jobs; actual TLS and MCP SDK read allow/cross deny, missing and malformed bearer, forged forwarded headers overwritten by NGINX, two rounds of Service and Pod-IP isolation, positive recovery; independent gateway/MCP/OPA-decision/backend correlation. No destructive fault injection.
- **Predecessor live**: linked actual reports from Gates01–09, including complete matrix, admission/RBAC/IAM, rate limits, revocation and rotation, and previous policy faults. Historical evidence, not a claim those exact tests were repeated today.
- **Deferred**: live model adversarial testing, RAG poisoning, supply-chain assurance, secret egress, volumetric DDoS, cross-cloud parity, tamper-resistant audit store. Record these residual risks; do not label them validated.

## 4. Prerequisites and local validation

Extract this folder beside gate01 through gate09. Complete Gate09 promotion/cleanup; retain original configs, evidence reports and SHA256 sidecars, original Gate03 public trust, Gate06 protected identity directory, Gate08 and Gate09 public infrastructure leaves including chain files. Reuse the pinned images, same CNI, same project and approved context. GKE must be isolated to the student. Use operator permissions only for approved certificate ceremony and deployment; reviewer reads configuration and logs. No service account keys or new cluster role bindings. Claude Code must operate on code and sanitized evidence only.

From gate10 (Bash or Git Bash):

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python scripts/validate_gate10.py fixture --report evidence/fixture.json
```

Expect 29 cases, 2 authorized calls and 27 cases with **zero** backend calls. Adapter status is not the HTTP status of MCP JSON-RPC; a real denied MCP tool call may be HTTP 200 with isError=true. Do not label fixture.json as live. Reports and hash files are append-only by convention; do not overwrite. SHA256 proves consistency, not signer authenticity.

## 5. Prepare live assessment

Use all same paths from Gate09, but keep the actual Gate09 leaf directory separate from the new Gate10 leaf directory. Recreate the bounded Gate08 test enrollment ceremony before refreshing the short-lived infrastructure leaves. Stop if previous roles were not retired. The operator manually confirms port-forward/bootstrap endpoint; use previous gate documentation, no shell tracing or credential logging.

```bash
set -e
export CTX='gke_PROJECT_LOCATION_CLUSTER'
kubectl config current-context
export PRIVATE=/secure/connected/project10-gate03
export PUBLIC="$PRIVATE/public"
export IDENTITY="$PRIVATE/ACTUAL_GATE06_IDENTITY_DIRECTORY"
export LISTENER="$PRIVATE/listener/listener.crt"
export OLD_LEAVES="$PRIVATE/ACTUAL_GATE08_INFRASTRUCTURE_DIRECTORY"
export G9_LEAVES="$PRIVATE/ACTUAL_GATE09_INFRASTRUCTURE_DIRECTORY"
export FRESH="$PRIVATE/gate10-infrastructure-$(date +%s)"
export ENROLLMENT="$PRIVATE/gate10-enrollment-$(date +%s)"
python -c 'import json,secrets; from pathlib import Path; p=Path("config/gate10.local.json"); p.open("x").write(json.dumps({"run_id":secrets.token_hex(5)},indent=2)+"\n")'

python ../gate08/scripts/configure_rotation.py \
  --gate03-config ../gate03/config/gate03.local.json \
  --gate03-report ../gate03/evidence/live.json \
  --public "$PUBLIC" --bootstrap-ca "$PUBLIC/bootstrap-root.crt" \
  --listener-cert "$LISTENER" --output "$ENROLLMENT"
python ../gate08/scripts/split_oauth.py "$IDENTITY/clients.json" "$ENROLLMENT"

python ../gate07/scripts/issue_gate07.py \
  --gate03-config ../gate03/config/gate03.local.json \
  --gate03-report ../gate03/evidence/live.json \
  --public "$PUBLIC" --bootstrap-ca "$PUBLIC/bootstrap-root.crt" \
  --listener-cert "$LISTENER" --output "$FRESH"

COMMON=(--config ../gate09/config/gate09.local.json --gate10-config config/gate10.local.json \
 --public "$PUBLIC" --leaves "$OLD_LEAVES" --fresh-leaves "$G9_LEAVES" \
 --new-leaves "$FRESH" --directory "$IDENTITY/directory.json")
python scripts/render_gate10.py "${COMMON[@]}" --phase refresh --output rendered-refresh
```

Note: --config and --fresh-leaves refer to **Gate09**, --new-leaves is Gate10. Defaults for earlier gate configs/reports are those used in Gate09; override individually if needed. Renderer checks prior live PASS and config/chain hashes, reconstructs exact Gate09 state, validates new independently signed P-384 leaves and rejects key reuse. At least 20 minutes remain at refresh render. Only six infrastructure leaves are mounted (30-minute lifespan); other compatibility leaves produced by the legacy issuer helper are not used. The refresh is deliberate forward-only single-replica cutover, not 5-minute automated client rotation or zero downtime.

Review rendered JSON, resource names and namespaces, owner and context before creating Secrets. Do not print the private keys.

```bash
while read -r ns secret slug; do
  kubectl --context "$CTX" -n "$ns" create secret tls "$secret" \
    --cert="$FRESH/$slug-chain.crt" --key="$FRESH/$slug.key"
done <<'CERTS'
p10-identity p10-gate10-keycloak-tls keycloak
p10-mcp-gateway p10-gate10-edge-server gateway
p10-mcp-gateway p10-gate10-upstream-client upstream-client
p10-mcp p10-gate10-mcp-server mcp-server
p10-policy-system p10-gate10-opa-tls opa
p10-mcp p10-gate10-pdp-client pdp-client
CERTS
kubectl --context "$CTX" apply -f rendered-refresh/00-config.json
kubectl --context "$CTX" apply -f rendered-refresh/02-keycloak.json
kubectl --context "$CTX" -n p10-identity rollout status deploy/keycloak --timeout=300s
kubectl --context "$CTX" apply -f rendered-refresh/03-opa.json
kubectl --context "$CTX" -n p10-policy-system rollout status deploy/opa-pdp --timeout=120s
kubectl --context "$CTX" apply -f rendered-refresh/04-mcp.json
kubectl --context "$CTX" -n p10-mcp rollout status deploy/mcp-server --timeout=120s
kubectl --context "$CTX" apply -f rendered-refresh/05-gateway.json
kubectl --context "$CTX" -n p10-mcp-gateway rollout status deploy/mcp-gateway --timeout=120s
kubectl --context "$CTX" -n p10-mcp-gateway exec deploy/mcp-gateway -- /usr/sbin/nginx -t -c /etc/p10/config/nginx.conf
```

After successful rollouts, delete only retired Gate09 transport Secrets (not CAs, realm, or policy). Keep old Gate09 public ConfigMaps until Gate10 acceptance.

```bash
kubectl --context "$CTX" -n p10-identity delete secret p10-gate09-keycloak-tls
kubectl --context "$CTX" -n p10-mcp-gateway delete secret p10-gate09-edge-server p10-gate09-upstream-client
kubectl --context "$CTX" -n p10-mcp delete secret p10-gate09-mcp-server p10-gate09-pdp-client
kubectl --context "$CTX" -n p10-policy-system delete secret p10-gate09-opa-tls
```

## 6. Run fresh live regression

Each Job receives only its own enrollment and OAuth secret. Tokenless service account; no role binding; ephemeral memory-backed client key; non-root read-only root. Each connects only to known existing lab targets. Job uses fresh certificates and tokens, official SDK, strict TLS. Run sequentially, with all other traffic stopped so audit counts are meaningful.

```bash
for actor in falcon lindworm; do
  kubectl --context "$CTX" -n p10-observability create secret generic "p10-gate10-$actor-enrollment" \
    --from-file=enrollment.json="$ENROLLMENT/$actor.json" \
    --from-file=oauth-secret="$ENROLLMENT/$actor-oauth.secret"
done
python scripts/render_gate10.py "${COMMON[@]}" --phase probes --output rendered-probes
kubectl --context "$CTX" apply -f rendered-probes/00-config.json
RUN_ID=$(python -c 'import json;print(json.load(open("config/gate10.local.json"))["run_id"])')
kubectl --context "$CTX" apply -f rendered-probes/01-falcon.json
kubectl --context "$CTX" -n p10-observability wait --for=condition=complete "job/p10-gate10-falcon-$RUN_ID" --timeout=190s
kubectl --context "$CTX" apply -f rendered-probes/02-lindworm.json
kubectl --context "$CTX" -n p10-observability wait --for=condition=complete "job/p10-gate10-lindworm-$RUN_ID" --timeout=190s
python scripts/validate_gate10.py live "${COMMON[@]}" --report evidence/live.json
```

At least 6 minutes of remaining infrastructure cert life at probe render. If expiry, endpoint drift, failed job, policy mismatch, log retention gap or unexpected traffic: stop, preserve report and diagnose. Do not change rules or bypass identity to get a PASS. For recovery, instructor controls a new forward certificate refresh and fresh run, not expired rollback. The validator checks exact current configuration and independent logs for 12 designated gateway traces, 8 policy decisions, exactly 4 backend receipts and 32 TCP observations (8 connected / 24 timeout). It does not rely exclusively on Job output. MCP SDK initialization and metadata requests aren't counted as tool calls. A refusal or DNS failure cannot masquerade as a proven CNI drop; no payload sent on direct TCP tests.

## 7. Definition of Done

- [ ] All 15 threat entries reviewed and explained; student proposes at least one new threat/test.
- [ ] Gate10 fixture PASS with exact 29 cases; 27 negatives produced no backend calls.
- [ ] Gate09 linked historical live evidence preserved and distinguished from current checks.
- [ ] Real Gate10 live PASS; 4 positive receipts, no unplanned dispatch; no direct bypass.
- [ ] Evidence hashes verified; no private keys, enrollment, raw tokens or secret data in Git/Jira.
- [ ] SpeechOPS demo in student's own words, including one residual risk.
- [ ] Instructor approves residual risk and cleanup. Keep Jira stories open until accepted.

Proceed to Gate11 only with accepted live evidence. Model-generated analysis will consume this evidence, never decide whether a denied call should execute. See `cleanup.md`.
