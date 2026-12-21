# Project 10 — Gate 08: Automated Certificate Rotation and Key Regeneration

Epic KONG-63. GKE active. Vertex Gemini remains the AI provider; Bedrock Claude optional. The cryptographic operations and all PASS/FAIL decisions are deterministic Python/OpenBao/OPA, not an AI workflow.

## 1. The business problem

What happens if an attacker steals the private key for an AI workload? A certificate that is valid for a year may remain useful for an attacker for a year unless it is revoked and that revocation is enforced.

Imagine a company badge that expires after seven minutes. Every five minutes the machine creates a completely new private key and receives a new badge proving the same identity. The old badge remains usable for the short overlap only if it has not expired or been revoked. The company still makes decisions using the stable identity, not the physical badge number.

There are two different operations:
- **Certificate renewal** can issue a new certificate around the existing public key.
- **Rekey/rotation** here means generate a completely new keypair, create and sign a CSR, obtain a new certificate, validate it, activate it atomically, and open new TLS connections using that keypair.

We are intentionally performing the second. Changing only a serial number is not evidence of rekeying. SHA256 of the DER SubjectPublicKeyInfo (SPKI) must change.

### Scope and threat trade-off

This gate automates five-minute rekey of **both AI-to-gateway mTLS client identities**, Falcon and Lindworm. Six other infrastructure credentials (NGINX server, NGINX upstream client, MCP server, Keycloak server, OPA server, MCP PDP client) are refreshed once with independent 30-minute Gate03/07 certificates for this exercise. They retain Gate07's verified transport and are not claimed to rotate every five minutes. The next engineering extension can separately automate those server/upstream rotations, with synchronized trust rollover and no restart/JWKS race. The OpenBao listener and CA keys are intentionally not rotated at this frequency.

The five-minute cadence is a training/policy choice, not evidence that frequent rotation compensates for weak cryptography or proves an alleged RSA break. Use approved modern cryptographic algorithms and protect key issuance, identity enrollment, revocation, and key custody.

## 2. Architecture

```mermaid
flowchart LR
 A["Falcon rotator: independent P-384 key"] -->|"AppRole + CSR only"| C["OpenBao pki-client"]
 B["Lindworm rotator: independent P-384 key"] -->|"Different AppRole + CSR only"| C
 C -->|"7-minute signed public leaf"| A
 C -->|"7-minute signed public leaf"| B
 A -->|"Fresh TLS 1.3 + OAuth"| G["NGINX"]
 B -->|"Fresh TLS 1.3 + OAuth"| G
 G -->|"Verified edge cert over pinned upstream mTLS"| M["MCP: Pydantic PEP"]
 M -->|"Fetch signed full CRL per request over HTTPS"| C
 M -->|"Verified JWKS"| K["Keycloak"]
 M -->|"Separate existing mTLS"| O["OPA: unchanged Gate07 rules"]
 M -->|"Explicit allow only"| F["Falcon / Lindworm simulated apps"]
 M -->|"Correlated public identifiers"| E["Gate08 validator"]
```

| Component | Namespace | Responsibility |
|---|---|---|
| OpenBao | p10-pki | Two exact CSR-only signing roles, separate AppRoles, signed CRL |
| Falcon / Lindworm rotation Jobs | p10-security-testing | Independent tokenless SAs, individual AppRole + OAuth Secret, private tmpfs key generation |
| NGINX Gateway | p10-mcp-gateway | TLS 1.3 client certificate chain verification, stable issuer/subject map, protected forwarding |
| MCP Server | p10-mcp | Actual upstream mTLS peer pin, exact leaf signature/SAN/EKU/TTL, current CRL, OAuth, OPA |
| OPA | p10-policy-system | Same Gate07 catalog and Rego, no LLM permission |
| Keycloak | p10-identity | Original enrolled OAuth subjects and scope |
| Simulated backend apps | p10-falcon / p10-lindworm | Unchanged private routes |

No public services, no new cloud identity permission, no wildcard NetworkPolicy. Dedicated client enrollment is an explicit CA trust model: Gate07's static edge leaf pin becomes CA-verified exact identity plus strict seven-minute profile and revocation check. CA trust alone is not enough. Exact role/ACL and CA admin security now matter because an authorized issuer that creates another compliant cert for an enrolled SAN can exercise that identity. OPA still checks both stable OAuth subject and tool/kingdom/resource. Gate06's token-to-SAN mapping is not an RFC8705 certificate-bound OAuth token.

## 3. Timing and operational contract

| Time (relative to first activation) | Action |
|---|---|
| 0 minutes | Generate P-384 private key 0 locally; sign CSR; activate and prove actual TLS + tool call |
| 5 minutes | Generate key 1; activate; verify new cert and prior cert during overlap |
| ~7 minutes | Attempt actual connection using expired generation 0; require explicit expiry rejection; delete old test pair |
| 10 minutes | Generate key 2; activate; remove generation 1 private pair |
| 15 minutes | Generate key 3; activate; prove 3 distinct transitions per identity |
| Shortly afterward | Revoke still-valid obsolete Falcon generation 2, require 403; isolate issuer ingress, require 503 and failed issuance; restore |
| Recovery | Fresh Falcon key/cert in new Job; same identity and OPA permission |

Seven-minute validity (420 seconds), 300-second monotonic target, 25-second schedule tolerance, two-minute planned overlap subject to signing/connection latency. No accelerated flag in live exercise. 4 initial generations per workload, 3 consecutive SPKI changes each, 1 independent Falcon recovery key = 9 distinct certificate serials, certificate fingerprints and SPKI hashes. Logs show both elapsed monotonic duration and UTC wall time.

The edge client emits a validated new keypair into private memory-backed emptyDir, files mode 0600, directory mode 0700. Create complete pair in a staging dir, parse and load it, rename directory, atomically replace current symlink, then load a new SSLContext from current. If any step fails, no partial pair is published and the finite lab Job stops/cleans up. The Job deliberately retains the minimum older key material for expiry/overlap/revocation tests only. Production should promptly retire old keys, use safe in-flight connection draining, encrypted/swap-protected memory and a managed lifecycle controller. tmpfs deletion is not a proof of physical zeroization; Runtime client private keys never enter a K8s Secret or issuer API. The bootstrap AppRole and OAuth secrets do reside in separately scoped K8s Secrets.

The gateway disables session tickets, session cache, early data and keepalive; clients use fresh TLS contexts and no keepalive reuse. This provides actual fresh-handshake evidence and avoids old authenticated connection reuse. The MCP verifies revocation status for each incoming request; already-admitted bounded operations can finish. No rollback to a prior leaf, no stale cached CRL, no insecure TLS.

## 4. Prerequisites

- Gates 01–07 extracted as siblings. Live PASS reports and all SHA256 sidecars. Gate07 cleanup/promotion performed; exact private network policy inventory retained. No other users/cert issuers during the deliberate fault exercise. This is a **disposable isolated class cluster**, NOT a production environment.
- Same GKE context, reviewed pinned Gate02 Python, Gate03 OpenBao, Gate04 NGINX, Gate06 Keycloak, Gate07 OPA images in approved Artifact Registry. No new image to pull; prewarm these approved images if necessary.
- Original encrypted out-of-repo Gate03 public CA directory, bootstrap root and listener cert; original Gate06 identity directory and clients.json. Keycloak retains p10-gate06-realm Secret. No new token identities learned from a request.
- Python 3.12, kubectl, gcloud, OpenBao authorized operator able to configure exact roles, AppRole, read issuer records, revoke one test leaf and rotate signed full CRL. An independent operator manually authorizes the scoped fault script; no pod holds this token, no root token in code or Secret.
- Gate07 transport certs are short-lived. Issue fresh independent infrastructure pairs immediately before rendering/cutover, with at least 1450 seconds (~24 minutes) remaining at render. Finish the 15+ minute live test, recovery and validation before infrastructure cert expiry. Do not disable expiry if timing is missed.
- Standard GKE quota supports two 100m CPU /128Mi request Jobs, each with 500m CPU /256Mi limit and 16Mi memory-backed key volume. Known cluster/registry/PD cost only; no model calls.

## 5. Local source review and tests

From gate08:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r ../gate02/requirements.lock -r requirements.txt
python -m pip check
python -m unittest discover -s tests -v
export CTX='gke_PROJECT_LOCATION_CLUSTER' # actual Gate01 context
kubectl config current-context
kubectl --context "$CTX" -n p10-pki get pod,svc,networkpolicy
kubectl --context "$CTX" -n p10-policy-system get pod,svc
cp config/gate08.example.json config/gate08.local.json
python -c 'import secrets; print(secrets.token_hex(5))'
```

Edit run_id in local config with generated 10-hex value. Review actual Gate07 OPA policy and regenerate/test Rego using Gate07 instructions if not already independently validated. Test fixtures do not authenticate to real OpenBao or GKE; they generate actual keys, certificates, signed CRLs, exercise local TLS/MCP SDK with mocked signer/PDP, and verify malformed/stale/revoked status handling. Review SPEECHOPS.md and Claude Code source-only exercises before cloud operations.

## 6. Prepare independent temporary enrollment

Use original secure directory names:

```bash
export PRIVATE=/secure/connected/project10-gate03
export PUBLIC="$PRIVATE/public"
export IDENTITY="$PRIVATE/ACTUAL_GATE06_IDENTITY_DIRECTORY"
export LISTENER="$PRIVATE/listener/listener.crt"
export ENROLLMENT="$PRIVATE/gate08-enrollment-$(date +%s)"
```

Authorized separate terminal, actual OpenBao pod name:

```bash
kubectl --context "$CTX" -n p10-pki port-forward --address 127.0.0.1 pod/ACTUAL_OPENBAO_POD 18200:8200
```

Keep port-forward active for issuance, fault controller and validation. It is bound to loopback only. Operator client verifies bootstrap root, expected listener fingerprint, TLS1.3. Runtime pods use the same bootstrap CA and fixed DNS hostname, TLS1.3. No public agent access to OpenBao.

```bash
python scripts/configure_rotation.py \
  --gate03-config ../gate03/config/gate03.local.json \
  --gate03-report ../gate03/evidence/live.json \
  --public "$PUBLIC" --bootstrap-ca "$PUBLIC/bootstrap-root.crt" \
  --listener-cert "$LISTENER" --output "$ENROLLMENT"
python scripts/split_oauth.py "$IDENTITY/clients.json" "$ENROLLMENT"
```

Type CONFIGURE-GATE08; authorized operator token via getpass, no shell argument. Refuses preexisting Gate08 auth mount or roles to prevent taking over unrelated credentials. Existing pki-client issuer must match Gate03. The script creates a signed full CRL (does not change the shared CRL config), creates two exact PKI roles and two AppRoles, reads them back, and stores the encrypted-directory-only enrollment files. Each RoleID/SecretID is independent; SecretID 45 minutes, maximum 16 logins, token 60 seconds and one API use, no default policy. Only named CSR sign path with exact common name allowed. Real worker negative tests request other role and other CN, require 403. A successful runtime response must not contain a private key.

Bootstrap secrets are a lab compromise: AppRole secret distributed once by instructor, not an automatically minted Kubernetes workload identity. Production can use short-lived platform identity enrollment (Kubernetes/JWT auth with bounded claims, dedicated reviewer, issuer trust/attestation) and automated secret distribution. Do not treat possession of Job SA alone as proof of AppRole identity.

## 7. Refresh non-rotating infrastructure certificates

Use the established Gate07 operator script to ensure exact 30-minute profiles on the six infrastructure identities. That script also creates three prior bootstrap test leaves (client, other-client, other-peer) because Gate07's reusable render contract expects them. Those three **are not mounted or accepted** by Gate08; do not deploy them. Their private files stay in protected operator directory and are disposed afterward.

```bash
export LEAVES="$PRIVATE/gate08-infrastructure-$(date +%s)"
python ../gate07/scripts/issue_gate07.py \
  --gate03-config ../gate03/config/gate03.local.json \
  --gate03-report ../gate03/evidence/live.json \
  --public "$PUBLIC" --bootstrap-ca "$PUBLIC/bootstrap-root.crt" \
  --listener-cert "$LISTENER" --output "$LEAVES"
```

The existing script confirmation remains ISSUE-GATE07 because it is issuing Gate07-compatible infrastructure profiles, not the new short-lived runtime client leaves. Render immediately. No keys committed, no static edge client key mounted.

## 8. Guarded render

```bash
COMMON=(
  --gate01-config ../gate01/config/gate01.local.json --gate01-report ../gate01/evidence/live.json
  --gate02-config ../gate02/config/gate02.local.json --gate02-report ../gate02/evidence/live.json
  --gate03-config ../gate03/config/gate03.local.json --gate03-report ../gate03/evidence/live.json
  --gate04-config ../gate04/config/gate04.local.json --gate04-report ../gate04/evidence/live.json
  --gate05-config ../gate05/config/gate05.local.json --gate05-report ../gate05/evidence/live.json
  --gate06-config ../gate06/config/gate06.local.json --gate06-report ../gate06/evidence/live.json
  --gate07-config ../gate07/config/gate07.local.json --gate07-report ../gate07/evidence/live.json
  --config config/gate08.local.json --public "$PUBLIC" --leaves "$LEAVES"
  --directory "$IDENTITY/directory.json" --listener-cert "$LISTENER"
)
python scripts/render_gate08.py "${COMMON[@]}" --output rendered
```

Use actual report filenames. Renderer checks linked evidence, directory and policy revision, prior OPA source, Gate01 exact policy inventory and prior private workloads, approved image digests, PKI profiles and remaining validity. Produces public Kubernetes JSON Lists (valid manifests), no private data or real credentials. Review before applying. Do not apply the whole directory; recovery and exercise stages must remain ordered.

## 9. Create only needed Secrets

Operator only; no debug shell tracing, never print Secret data.

```bash
set -e
while read -r ns secret slug; do
  kubectl --context "$CTX" -n "$ns" create secret tls "$secret" --cert="$LEAVES/$slug-chain.crt" --key="$LEAVES/$slug.key"
done <<'CERTS'
p10-identity p10-gate08-keycloak-tls keycloak
p10-mcp-gateway p10-gate08-edge-server gateway
p10-mcp-gateway p10-gate08-upstream-client upstream-client
p10-mcp p10-gate08-mcp-server mcp-server
p10-policy-system p10-gate08-opa-tls opa
p10-mcp p10-gate08-pdp-client pdp-client
CERTS
for actor in falcon lindworm; do
  kubectl --context "$CTX" -n p10-security-testing create secret generic "p10-gate08-$actor-enrollment" \
    --from-file=enrollment.json="$ENROLLMENT/$actor.json" \
    --from-file=oauth-secret="$ENROLLMENT/$actor-oauth.secret"
done
```

No worker gets another worker's OAuth or AppRole Secret. The distinct Gate08 client private keys are generated in each pod and not stored in Kubernetes Secrets. Secure Kubernetes RBAC must prevent arbitrary Secret reads, pod creation, debug injection and unauthorized exec; NetworkPolicy labels alone are not a workload identity guarantee.

## 10. Upgrade MCP and transport, retain OPA policy

```bash
kubectl --context "$CTX" apply -f rendered/00-config.json
kubectl --context "$CTX" apply -f rendered/01-paths.json
kubectl --context "$CTX" apply -f rendered/02-bao-ingress.json
kubectl --context "$CTX" apply -f rendered/03-keycloak.json
kubectl --context "$CTX" -n p10-identity rollout status deployment/keycloak --timeout=300s
kubectl --context "$CTX" apply -f rendered/04-opa.json
kubectl --context "$CTX" -n p10-policy-system rollout status deployment/opa-pdp --timeout=120s
kubectl --context "$CTX" apply -f rendered/05-mcp.json
kubectl --context "$CTX" -n p10-mcp rollout status deployment/mcp-server --timeout=120s
kubectl --context "$CTX" apply -f rendered/06-gateway.json
kubectl --context "$CTX" -n p10-mcp-gateway rollout status deployment/mcp-gateway --timeout=120s
```

Keycloak restarts with original realm and possibly fresh JWKS; MCP is started after Keycloak ready and reloads trusted keys. Stop if real service-account subjects mismatch. No unverified JWKS or token acceptance. OPA uses unchanged p10-gate07-policy and p10-gate07-opa-trust ConfigMaps; only TLS leaf refreshed. Single-replica infrastructure cutover can briefly interrupt service. No claim of production zero downtime.

NGINX TLS chain/issuer/subject verification remains. It strips request headers and sends actual SSL-layer leaf in escaped public PEM only over independently authenticated upstream mTLS. MCP verifies native peer fingerprint before reading any forwarded identity, checks exact signer/subject/SAN/client EKU, short lifespan and certificate validity, and computes SHA256 from DER and SPKI itself (not caller values). It fetches the complete issuer CRL from fixed OpenBao HTTPS endpoint per request, verifies signature and validity, refuses unsupported critical/delta/partitioned CRL forms, denies revoked certificates. Online CRL requirement makes issuer outage fail closed. This is an explicit availability tradeoff; production requires HA and a reviewed bounded staleness policy. No CRL caching here, not an OCSP or PKI-wide revocation solution; the rotating edge client issuer is the one covered.

After rollouts delete just obsolete Gate07 operational credentials/configs:

```bash
kubectl --context "$CTX" -n p10-identity delete secret p10-gate07-keycloak-tls
kubectl --context "$CTX" -n p10-policy-system delete secret p10-gate07-opa-tls
kubectl --context "$CTX" -n p10-mcp-gateway delete secret p10-gate07-edge-server p10-gate07-upstream-client
kubectl --context "$CTX" -n p10-mcp-gateway delete configmap p10-gate07-nginx p10-gate07-gw-trust
kubectl --context "$CTX" -n p10-mcp delete secret p10-gate07-mcp-server p10-gate07-pdp-client
kubectl --context "$CTX" -n p10-mcp delete configmap p10-gate07-mcp-code p10-gate07-mcp-public
```

Keep previous permanent policies, Keycloak realm, OPA policy/trust, backend, OpenBao.

## 11. Actual five-minute rotation and fault testing

Ensure the private lab is isolated; deliberately blocking OpenBao ingress interrupts all Gate08-bound calls. There is no public or production endpoint. Do not run concurrent other MCP traffic or change workload pods during measurement. Maintain terminal with fault script; it waits for live checkpoints, no manual timing race if launched promptly. If this controller is interrupted, restore ingress immediately as shown below.

```bash
RUN_ID=$(python -c 'import json; print(json.load(open("config/gate08.local.json"))["run_id"])')
NS=p10-security-testing
mkdir -p evidence
kubectl --context "$CTX" apply -f rendered/07-rotate.json
python scripts/exercise_faults.py \
  --gate01-config ../gate01/config/gate01.local.json --config config/gate08.local.json \
  --public "$PUBLIC" --listener-cert "$LISTENER" --rendered rendered \
  --output evidence/faults.json --crl-output evidence/revoked.crl
```

Type EXERCISE-GATE08 and use authorized operator token via getpass. The controller waits about 15 minutes, verifies the former Falcon generation 2 public cert against actual OpenBao issuer record and overlap evidence, and revokes **that one exact still-valid certificate** via serial. Revocation is permanent for that leaf; not issuer revocation. Force complete CRL rebuild and retain signed DER snapshot. Falcon waits for membership, then uses its still-valid old key and new OAuth token through actual gateway; expect 403 certificate_revoked. Next the controller waits for Lindworm to finish, removes only two Gate08 OpenBao ingress policies, verifies default deny remains, and waits for Falcon to fail fresh signing and a valid cert request to return 503 revocation_status_unavailable. Normal policies are restored in finally even on a handled exception. A sudden process kill cannot guarantee restoration.

In a separate terminal you can watch only sanitized logs:

```bash
kubectl --context "$CTX" -n "$NS" logs -f "job/p10-gate08-falcon-rotate-$RUN_ID"
```

If interrupted or uncertain, restore only normal ingress:

```bash
kubectl --context "$CTX" apply -f rendered/02-bao-ingress.json
kubectl --context "$CTX" -n p10-pki get networkpolicy
```

Do not claim PASS on a partially completed run. Stop and follow cleanup.md; no fallback to stale CRL, old key, broad policy, HTTP or accepting arbitrary certs.

After successful fault controller exit, confirm jobs complete and start recovery:

```bash
kubectl --context "$CTX" -n "$NS" wait --for=condition=complete "job/p10-gate08-falcon-rotate-$RUN_ID" --timeout=60s
kubectl --context "$CTX" -n "$NS" wait --for=condition=complete "job/p10-gate08-lindworm-rotate-$RUN_ID" --timeout=60s
kubectl --context "$CTX" apply -f rendered/08-recover.json
kubectl --context "$CTX" -n "$NS" wait --for=condition=complete "job/p10-gate08-falcon-recover-$RUN_ID" --timeout=180s
kubectl --context "$CTX" -n "$NS" logs "job/p10-gate08-falcon-recover-$RUN_ID"
```

Recovery creates a genuinely new key, signs new CSR and repeats authorized own-kingdom and cross-kingdom denial. No old key reused. Temporary Jobs delete in-memory key directories when completed. This is a finite teaching harness, not a permanent enterprise rotation controller.

## 12. Independent validator (before cleanup)

Keep port-forward active. Validate while infrastructure leaves remain valid:

```bash
python scripts/validate_gate08.py "${COMMON[@]}" \
  --fault-report evidence/faults.json --crl evidence/revoked.crl --report evidence/live.json
```

The validator checks exact running pod specs, digest/version, narrow policy inventory, names of Secrets (never values), actual completed Job logs and timing. It reads actual public issued certificate records from OpenBao via pinned loopback TLS, including expired certs (stored until tidy), verifies each profile and reconstructs serial/cert/SPKI. It checks full signed CRL snapshot and confirms revoked old cert was unexpired when rejected. It correlates gateway live serial, MCP verified leaf hash, OAuth principal and exact OPA decision/dispatch/backend receipt. No secret or private key in evidence. Report SHA256 protects integrity against a known digest, not signed independent attestation. Evidence limited to observed logs and scoped test window, not proof of every possible hidden action.

| Check | Expected |
|---|---|
| Real signing role isolation | Two 403 attempts per actor: foreign role and foreign CN |
| Initial rotations | 4 Falcon + 4 Lindworm, 3 consecutive SPKI changes for each |
| New key following recovery | 1 Falcon |
| Stable OAuth subject and same OPA catalog | All nine generations |
| Successful TLS/tool proofs | 12 allowed tool receipts (nine current and three overlap) |
| Cross-kingdom denied | Nine (per active generation incl recovery); no observed backend dispatch |
| Expired leaves | Both gen0 rejected after expiry (HTTP certificate rejection or explicit TLS expiry alert) |
| Revoked leaf | Falcon gen2 HTTP403, signed CRL membership, still-valid time |
| Issuer inaccessible | Failed fresh issuance; no new active pair; HTTP503 from MCP |
| Recovery | New distinct key; authorized operations resume; cross-kingdom still denied |
| Bypass | Direct MCP TCP route denied |

Sanitized evidence record (illustrative only):

```json
{
  "event": "rotation_activated",
  "actor": "falcon",
  "generation": 2,
  "elapsed_s": 600.8,
  "serial": "PUBLIC_SERIAL",
  "cert_sha256": "PUBLIC_CERTIFICATE_HASH",
  "spki_sha256": "NEW_PUBLIC_KEY_HASH",
  "not_before": "PUBLIC_UTC",
  "not_after": "PUBLIC_UTC"
}
```

No bearer, OAuth client secret, AppRole SecretID/RoleID, signer token, private key, CSR contents, raw JWT or forwarded PEM in output. Protect even public audit identifiers. Retain sanitized report and hash for the one-year lab evidence retention; CRL snapshot is protected local evidence because it may contain other public serials.

## 13. Troubleshooting

| Symptom | Investigate |
|---|---|
| AppRole login rejected | Correct isolated enrollment files, SecretID TTL/use count, exact role and auth mount; never reuse root token |
| CSR sign 403 | Sign path, exact common name, ACL and role; no wildcard override |
| Rotation stopped | Issuance/network/time failure, key mismatch, profile violation, missed schedule. Do not claim old key renewed |
| NGINX 403 certificate invalid | Actual issuer/chain, expiry, TLS1.3, exact issuer/subject |
| MCP 403 invalid_edge_certificate | Gate08 seven-minute profile, exact SAN/EKU, signature, retired 30-minute leaf; no bypass |
| MCP 403 certificate_revoked | Signed issuer CRL contains serial; re-enroll or issue new key only when authorized |
| MCP 503 revocation_status_unavailable | Private path, bootstrap CA/hostname, signed CRL freshness and issuer health; restore reviewed policies |
| OAuth 401/403 | Original Keycloak realm/issuer and subject-to-SAN verification; fresh access token |
| POLICY_DENIED | Authenticated identity is not authorized for target; never grant wildcard |
| Fault controller fails | Restore reviewed ingress, preserve failed evidence, use fresh run with instructor guidance |
| Infrastructure cert nearing expiry | Abort safely, refresh all six fixed leaves and re-render with new lab run; never disable TLS validation |

## 14. Definition of Done

- Predecessor Gate07 live PASS, exact OPA catalog/grants and stable identities retained.
- Two distinct short-lived AppRoles, exact CSR-only ACLs and independent keys. No generated client private key exported.
- Four generations per actor with verified actual five-minute schedule and SPKI change; fresh TLS/SDK proofs, not certificate timestamps alone.
- Live overlap, expiry, real revocation + signed CRL, issuer path failure and restored fresh-key recovery pass.
- Exact dispatch/deny evidence validated; record report/hash. Complete SpeechOPS, Claude Code questions, Jira stories. Perform controlled promotion/retirement per cleanup.md.
- Instructor makes final acceptance; nothing closes based on code generation.

## 15. References and limitations

- OpenBao PKI API: https://openbao.org/docs/api/secret/pki/
- OpenBao AppRole API: https://openbao.org/docs/api/auth/approle/
- PKI certificate and revocation considerations: https://openbao.org/docs/secrets/pki/considerations/
- NGINX SSL module: https://nginx.org/en/docs/http/ngx_http_ssl_module.html
- Cryptography X.509 API: https://cryptography.io/en/latest/x509/reference/
- Gate07 OPA application authorization and prior Gate06 OAuth model.

The authoring environment does not provide a live GKE/OpenBao/NGINX/Keycloak/OPA deployment. Local tests are real crypto and TLS fixture tests plus mocked issuer/PDP traffic, not real 15-minute cluster rotation. Actual role/API, CRL delivery, NetworkPolicy enforcement, gateway behavior and full live acceptance remain mandatory. Five-minute automation here is specifically the two edge client certs; no root/CA rekey, server certificate automation, HA or production compliance claim. Production should evaluate operational load (12 issuances/hour/identity at five minutes), compromise recovery and safe rollout rather than blindly choosing smaller TTLs.
