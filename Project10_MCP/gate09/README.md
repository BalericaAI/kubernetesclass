# Project 10 — Gate 09: Network Isolation and Hardening

Epic KONG-64. GKE active; Vertex AI/Gemini primary. AWS/EKS and Bedrock/Claude remain a later optional implementation, not an automatic failover around security gates.

## 1. Business problem

An AI agent is a program running with a network identity and permissions. If the agent is compromised by prompt injection, a dependency, a leaked credential or a programming error, it must not suddenly gain the right to read private keys, access the Kubernetes control plane, open a public Service or reach another company's backend.

Think of an office building. A visitor may enter reception, not the server room. A badge lets them through a specific door, not every door. Each department has an independent lock, and the security officer checks what they can do once inside.

Gate09 answers four questions:
1. Who may communicate, with what destination, and on which port?
2. Who may administer K8s resources and obtain credentials?
3. What resource, time and rate limits constrain a legitimate connection?
4. Can an independent engineer reproduce the evidence?

NetworkPolicy concerns Layer 3/4 reachability; mTLS authenticates workload peers; OAuth authenticates the client principal; OPA authorizes tool/resource/action. None replaces another. Pydantic validates structured contracts; LangGraph/Vertex can consume findings in later gates but do not decide whether these controls pass.

## 2. Architecture

```mermaid
flowchart LR
  A["MCP-facing agent<br/>p10-observability"] -->|443 TLS| G["NGINX gateway<br/>p10-mcp-gateway"]
  A -->|8443| I["Keycloak<br/>p10-identity"]
  A -->|8200 CSR enrollment only| B["OpenBao<br/>p10-pki"]
  G -->|8443 upstream mTLS| M["MCP<br/>p10-mcp"]
  M -->|8443 OAuth/JWKS| I
  M -->|8200 signed CRL| B
  M -->|8443 deterministic decision| O["OPA<br/>p10-policy-system"]
  M -->|8080 authorized backend| F["Falcon"]
  M -->|8080 authorized backend| L["Lindworm"]
  V["Vertex-only inference workload<br/>p10-observability"] -->|WIF metadata| W["GKE metadata server"]
  V -->|443 approved API VIP| X["Vertex Gemini"]
  U["Untrusted probe<br/>p10-security-testing"] -. denied .-> M
  A -. denied .-> F
  V -. denied .-> G
```

### Actual TCP communication matrix

A = allowed; D = denied. Destination rows use Service port then actual Pod target port. Responses to permitted connections are stateful, not new reverse-direction permissions.

| Source | Gateway 443/8443 | MCP 8443 | PKI 8200 | Keycloak 8443 | OPA 8443 | Falcon 8080 | Lindworm 8080 | Google API VIP 443 | Metadata 80 |
|---|---|---|---|---|---|---|---|---|---|
| Agent | A | D | A | A | D | D | D | D | D |
| Gateway | D | A | D | D | D | D | D | D | D |
| MCP | D | D | A | A | A | A | A | D | D |
| PKI | D | D | D | D | D | D | D | D | D |
| Identity | D | D | D | D | D | D | D | D | D |
| OPA | D | D | D | D | D | D | D | D | D |
| Falcon | D | D | D | D | D | D | D | D | D |
| Lindworm | D | D | D | D | D | D | D | D | D |
| Vertex-only | D | D | D | D | D | D | D | A | A |
| Untrusted | D | D | D | D | D | D | D | D | D |

DNS permitted for MCP, gateway, agent and Vertex-only using the verified Gate01 DNS configuration. NetworkPolicy selects namespace AND Pod labels, with exact ports. The default-deny policies in all nine namespaces remain in place. A broad additional allow can override intended isolation because standard NetworkPolicies are additive. No public LoadBalancer, NodePort, Ingress or wildcard egress is added. NetworkPolicies do not enforce arbitrary domains, certificate validity or HTTP methods, and DNS may provide a separate exfiltration route. Node-local/host traffic and advanced CNI/admin policies can behave differently: prove actual behavior; investigate any unexpected access, not relax the expectation.

The p10-observability agent profile reaches only the gateway (edge transport), the OAuth issuer and the OpenBao signing endpoint. These TCP permissions are NOT authority to issue a certificate, fetch secrets or invoke an MCP tool. OpenBao Gate08 roles and AppRole ACLs, MCP's signed CRL verification, OAuth and OPA still apply. Vertex-only is a separate lab workload with no MCP/PKI route or app credentials. A future orchestrator needs a reviewed typed interservice interface; no indiscriminate merging of permissions.

## 3. Requirements

- Gates 01–08 extracted as sibling directories. All actual live PASS reports with SHA256 sidecars, original student configs and Gate08 promotion/cleanup completed. Gate08 report must establish three SPKI transitions per identity; never use example reports as evidence.
- Existing GKE Standard with NetworkPolicy or Dataplane V2, or supported Autopilot. Instructor-approved current context; dedicated isolated student GCP project and cluster. No competing users/workloads during the exercise. CNI must actually enforce the stated matrix.
- Existing Gate01 inference-only Terraform custom role and direct principal for the original p10-observability/vertex-probe-sa; restore that reviewed binding if retired. No service account JSON keys. Use the original Gate01 approved private Google API DNS/VIP setup. GKE WIF metadata routes differ by dataplane. For Dataplane V2 the documented pair is 169.254.169.254/32 on TCP 80 and 8080; for supported non-Dataplane V2 versions it is 169.254.169.252/32 on TCP 987 and 988. The canonical metadata client endpoint used in the TCP matrix is 169.254.169.254:80.
- Approved Gate01 and Gate02 Python images, Gate03 OpenBao, Gate04 NGINX, Gate06 Keycloak and Gate07 OPA images. All prior reviewed digests retained. Existing local Python 3.12 with pinned requirements and dependencies from prior gates.
- Original Gate03 public CA files and listener cert, Gate06 protected identity directory, public leaf certificates from the original Gate08 run (all nine public .crt files, even if expired). For source reconstruction old compatibility leaves are needed; never mount them.
- Authorized operator for issuance, OpenBao enrollment, protected Secret creation, Kubernetes deployment; separate read-only reviewer with get/list/logs, impersonation including service-account groups (and dry-run create rights), GCP describe/role/project IAM read. Do not grant these administrative permissions to agents or Claude Code.

## 4. Source review and prepare

Work from gate09/ with Bash or Git Bash. Set actual paths; no shell tracing; no private artifacts in Git. Retain prior report and config files.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
cp config/gate09.example.json config/gate09.local.json
python -c 'import json,secrets; p="config/gate09.local.json"; open(p,"w").write(json.dumps({"run_id":secrets.token_hex(5)},indent=2)+"\n")'
export CTX='gke_PROJECT_LOCATION_CLUSTER'
kubectl config current-context
export PRIVATE=/secure/connected/project10-gate03
export PUBLIC="$PRIVATE/public"
export IDENTITY="$PRIVATE/ACTUAL_GATE06_IDENTITY_DIRECTORY"
export LISTENER="$PRIVATE/listener/listener.crt"
export OLD_LEAVES="$PRIVATE/ACTUAL_GATE08_INFRASTRUCTURE_DIRECTORY"
export FRESH="$PRIVATE/gate09-infrastructure-$(date +%s)"
export ENROLLMENT="$PRIVATE/gate09-enrollment-$(date +%s)"
```

The scripts default to sibling gateXX/config/gateXX.local.json and gateXX/evidence/live.json. Override using --gateXX-config and --gateXX-report for actual filenames. All eight chained predecessor reports and configured hashes are required. Hash sidecars detect changes; they are not digitally signed audit attestations.

## 5. Re-enroll one short-lived test principal

Gate08 retired its temporary roles. Use the existing Gate08 ceremony to recreate two bounded CSR-only AppRoles (only Falcon enrollment is used here). Begin before issuing 30-minute transport certificates; use the dedicated port-forward specified by Gate03/Gate08. The script prompts for operator token without echo. Keep protected credential files outside the repo. Do not pass token on command line.

```bash
python ../gate08/scripts/configure_rotation.py \
  --gate03-config ../gate03/config/gate03.local.json \
  --gate03-report ../gate03/evidence/live.json \
  --public "$PUBLIC" --bootstrap-ca "$PUBLIC/bootstrap-root.crt" \
  --listener-cert "$LISTENER" --output "$ENROLLMENT"
python ../gate08/scripts/split_oauth.py "$IDENTITY/clients.json" "$ENROLLMENT"
```

The rate test obtains a fresh P-384 client key inside its memory-backed Pod. Only the Falcon RoleID and SecretID and own OAuth secret are made available to that Job. The other temporary enrollment never becomes a Kubernetes Secret. No new cluster role binding.

## 6. Refresh infrastructure without weakening trust

Gate08's transport leaves were 30 minutes; students may resume days later. Re-use Gate07's issuer script with existing CA and profiles to generate new independent infrastructure leaves. Stage six new Secrets and immutable config, restart safely in order. Three compatibility leaves output by the reused issuer helper are source-reconstruction inputs only, not mounted or accepted as Gate09 edge identities. The old private files are not read by the Gate09 renderer/validator. The provided refresh is a controlled single-replica cutover, not automated server rotation or production zero downtime.

```bash
python ../gate07/scripts/issue_gate07.py \
  --gate03-config ../gate03/config/gate03.local.json \
  --gate03-report ../gate03/evidence/live.json \
  --public "$PUBLIC" --bootstrap-ca "$PUBLIC/bootstrap-root.crt" \
  --listener-cert "$LISTENER" --output "$FRESH"
COMMON=(--config config/gate09.local.json --public "$PUBLIC" --leaves "$OLD_LEAVES" \
  --fresh-leaves "$FRESH" --directory "$IDENTITY/directory.json")
python scripts/render_gate09.py "${COMMON[@]}" --phase hardening --output rendered-hardening
```

Original Gate08 public leaf fingerprints must match original evidence. The new public leaves are checked against actual previous trust, signature, SAN, EKU, bounded lifetime and distinct SPKIs. Preflight compares exact original immutable configs and deployment specs; expired TLS workloads may be unready but cannot drift. At least twenty minutes of current infrastructure lifetime at the first render. Do not use stale or manually altered manifests.

Create named Secrets only after reviewing generated manifests and confirming CTX. kubectl validates TLS key/cert correspondence. Never use -o yaml on Secrets.

```bash
set -e
while read -r ns secret slug; do
  kubectl --context "$CTX" -n "$ns" create secret tls "$secret" --cert="$FRESH/$slug-chain.crt" --key="$FRESH/$slug.key"
done <<'CERTS'
p10-identity p10-gate09-keycloak-tls keycloak
p10-mcp-gateway p10-gate09-edge-server gateway
p10-mcp-gateway p10-gate09-upstream-client upstream-client
p10-mcp p10-gate09-mcp-server mcp-server
p10-policy-system p10-gate09-opa-tls opa
p10-mcp p10-gate09-pdp-client pdp-client
CERTS
kubectl --context "$CTX" apply -f rendered-hardening/00-config.json
kubectl --context "$CTX" apply -f rendered-hardening/01-policies.json
kubectl --context "$CTX" apply -f rendered-hardening/02-keycloak.json
kubectl --context "$CTX" -n p10-identity rollout status deployment/keycloak --timeout=300s
kubectl --context "$CTX" apply -f rendered-hardening/03-opa.json
kubectl --context "$CTX" -n p10-policy-system rollout status deployment/opa-pdp --timeout=120s
kubectl --context "$CTX" apply -f rendered-hardening/04-mcp.json
kubectl --context "$CTX" -n p10-mcp rollout status deployment/mcp-server --timeout=120s
kubectl --context "$CTX" apply -f rendered-hardening/05-gateway.json
kubectl --context "$CTX" -n p10-mcp-gateway rollout status deployment/mcp-gateway --timeout=120s
kubectl --context "$CTX" -n p10-mcp-gateway exec deployment/mcp-gateway -- /usr/sbin/nginx -t -c /etc/p10/config/nginx.conf
```

NGINX adds 5 requests/s with burst 6 per stable certificate identity, 24 concurrent connections, HTTP 429 for limits. Stable identity avoids resetting a limiter just by rekeying or changing IP. Existing 16 KiB max body, 8s header/body idle, 3s upstream connect, 10s upstream send, 18s upstream read bounds preserved. Idle timeouts are not absolute end-to-end deadlines. MCP retains Gate08 native upstream peer pin and CRL checks, OAuth, Gate07 OPA, existing concurrency bound; no AI bypass. Single-instance limiter state resets on restart and is not a distributed quota. L4 TLS-handshake floods aren't covered by an HTTP limiter.

Once ALL rollouts succeed, remove only obsolete Gate08 transport Secrets. Retain old public Gate08 ConfigMaps until acceptance; they are not mounted by active deployments.

```bash
kubectl --context "$CTX" -n p10-identity delete secret p10-gate08-keycloak-tls
kubectl --context "$CTX" -n p10-policy-system delete secret p10-gate08-opa-tls
kubectl --context "$CTX" -n p10-mcp-gateway delete secret p10-gate08-edge-server p10-gate08-upstream-client
kubectl --context "$CTX" -n p10-mcp delete secret p10-gate08-mcp-server p10-gate08-pdp-client
```

## 7. Render the actual network path exercise

Create Falcon-only enrollment in the observability namespace; not shared with the network/Vertex probe containers.

```bash
kubectl --context "$CTX" -n p10-observability create secret generic p10-gate09-falcon-enrollment \
  --from-file=enrollment.json="$ENROLLMENT/falcon.json" \
  --from-file=oauth-secret="$ENROLLMENT/falcon-oauth.secret"
python scripts/render_gate09.py "${COMMON[@]}" --phase probes --output rendered-probes
kubectl --context "$CTX" apply -f rendered-probes/00-config.json
kubectl --context "$CTX" apply -f rendered-probes/03-network-jobs.json
kubectl --context "$CTX" apply -f rendered-probes/04-rate-job.json
```

Renderer measures actual Service IPs, their exact selectors/ports and original ready Pod UID/IP via EndpointSlice. It records immutable target snapshots; no invented IPs. Ten finite Jobs test all seven Service addresses and all seven Pod IPs, plus the configured Google API VIP and canonical metadata endpoint, twice each (320 TCP observations). Vertex-only also resolves the configured AI API host inside the exact allowed VIP, requires metadata-based ADC and makes one bounded nonempty Gemini request without logging model output.

Seven credential-free source Jobs use the same network-policy labels as the respective operational workloads to test policy membership, but use an independent tokenless SA and no key/Secret mounts. A deliberately unsatisfied readiness gate keeps these Jobs unready and unable to serve matched Services. Services must not publish unready addresses; the validator binds actual Job Pods, verifies the readiness gate, and requires only the original ready endpoints. The operator alone creates these Jobs; allowing arbitrary users to spoof pod labels would defeat this assurance. These Jobs prove the live label/CNI path rather than exercising the running application process. The real application flow is separately tested by the rate client's TLS/OAuth/OPA regression. The test does not scan unknown addresses or use external unapproved targets.

Allowed TCP requires actual connect; denied requires timeout twice, not connection refused, DNS failure or missing endpoint. A deny at Layer3/4 does not tell which side dropped it; prior Gate01 separates ingress/egress tests. Service and Pod address tests detect direct bypass. If GKE metadata/node-local traffic is reachable outside the approved WIF profile, the gate fails; escalate to cluster/network security owner and use reviewed cluster-level controls rather than falsifying evidence.

Wait shortly for all Jobs to complete before launching validator. Rate probe executes one pre/post own-kingdom allow and cross-kingdom deny, one missing OAuth 401, exactly 20 no-token burst requests, an oversized 17 KiB request for 413, and one incomplete body for 408 (only idle timeout; no unsafe load). It validates server pin, fresh seven-minute client cert, actual mTLS and MCP SDK. Never run against production, Internet services or someone else's cluster.

```bash
RUN_ID=$(python -c 'import json;print(json.load(open("config/gate09.local.json"))["run_id"])')
kubectl --context "$CTX" get jobs -A -l managed-by=gate09
for item in gateway:p10-mcp-gateway mcp:p10-mcp pki:p10-pki identity:p10-identity opa:p10-policy-system falcon:p10-falcon lindworm:p10-lindworm agent:p10-observability vertex:p10-observability untrusted:p10-security-testing; do
  source_name="${item%%:*}"
  ns="${item#*:}"
  kubectl --context "$CTX" -n "$ns" wait --for=condition=complete "job/p10-gate09-matrix-$source_name-$RUN_ID" --timeout=180s
done
kubectl --context "$CTX" -n p10-observability wait --for=condition=complete "job/p10-gate09-rate-agent-$RUN_ID" --timeout=180s
```

## 8. Validate, do not trust self-reported PASS

```bash
python scripts/validate_gate09.py "${COMMON[@]}" --report evidence/live.json
```

The independent validator verifies:
- Eight predecessor reports and hashes, current config, fresh public certs and exact active/old public configs.
- GKE context, CNI enforcement configured, WIF pool, approved project, exact namespace NetworkPolicy inventory, restricted PSS, quotas/Limits, tokenless SAs, pinned exact deployment/Pod specs, private Service inventory and no Ingress.
- Actual healthy stable Service/Pod UIDs/IPs against immutable probe plan, exact Jobs and owned Pods, no unexpected Pods, timestamps and exact per-path log records. Nonempty Vertex response and DNS/VIP constraints plus direct project IAM role review.
- Actual NGINX 429 limiter status and denied 413/408 with no matching MCP request. OAuth 401 reached MCP but not OPA dispatch. Successful own-kingdom receipts and explicit cross-kingdom OPA deny before and after load, matching gateway request IDs and client fingerprint.
- Effective RBAC via impersonation with all relevant service account groups. Four agent accounts across all nine namespaces, other SAs tested for high-risk operations in own/PKI/MCP namespaces. Denied Secret reads/list/watch, workload/policy mutations, exec/attach/portforward, ephemeral container creation, service account token issuance, rolebinding creation, quota/config mutation, selected cluster escalation. Expect many bounded read-only authorization checks; it can take several minutes. Not a proof of all possible permissions. If the reviewer lacks impersonation permissions, result is INCONCLUSIVE, not PASS.
- Positive server-side dry-run controls, privileged Pod rejected by Restricted PSS, CPU limit above LimitRange rejected, NodePort Service rejected by ResourceQuota. No dry-run object created. No grant to agents to perform mutations.
- Direct project WIF custom role contains only aiplatform.endpoints.predict; one intended unconditional principal, no extra direct project grants to class workload principals or broad pool principalSets. Review inherited folder/org, service-account impersonation and resource-level IAM separately. This is not a full IAM audit.

A 429 is not a transport failure; a 401 isn't a bad cert; a TCP timeout does not prove a particular policy was responsible. Students must describe layers and evidence. PASS requires ALL checks passing. FAIL or INCONCLUSIVE is non-promotable. Report writes JSON plus SHA256 sidecar only, never Secret contents, tokens, private keys or prompt text. Internal topology/security evidence should remain in protected storage. Attach sanitized summary to Jira; not raw logs or cert credentials.

## 9. Definition of done

- Prior Gate08 report verified, new transport certs valid during rate exercise.
- All 320 observed TCP outcomes match declared matrix; Vertex inference-only probe succeeds and others cannot reach metadata/VIP.
- No agent can read protected Secrets or mutate policies/workloads via tested API authorizations. Server-side PSS, LimitRange and quota negatives independently verified.
- Real TLS, rate, body/idle-timeout and OAuth/OPA regressions pass.
- Evidence retained, SpeechOPS demonstrated, temporary enrollment and probes removed as described in cleanup.md. No claim of FedRAMP certification.
- If any check fails or remains inconclusive, do not proceed to Gate10; correct architecture and repeat in a new reviewed run.

## 10. References and extension
- Kubernetes NetworkPolicies: https://kubernetes.io/docs/concepts/services-networking/network-policies/
- Pod readiness gates: https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/
- GKE network policies: https://cloud.google.com/kubernetes-engine/docs/how-to/network-policy
- GKE WIF troubleshooting: https://cloud.google.com/kubernetes-engine/docs/troubleshooting/workload-identity
- Kubernetes ResourceQuota: https://kubernetes.io/docs/concepts/policy/resource-quotas/
- NGINX rate limiting: https://nginx.org/en/docs/http/ngx_http_limit_req_module.html
- NGINX connection limiting: https://nginx.org/en/docs/http/ngx_http_limit_conn_module.html

Production extension: use separate managed workload enrollment per actual principal, protected admission for pod label/SA ownership (Gatekeeper/ValidatingAdmissionPolicy), deny unauthorized external egress through managed proxy, review DNS exfiltration, prioritize cloud IAM least privilege, use HA PKI/OPA/gateway, distributed rate controls, stronger workload identity/token binding and continuous monitoring. Gate09 deliberately does not equate Kubernetes labels with cryptographic identity or claim complete malicious-node protection.
