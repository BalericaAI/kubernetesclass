# Project 10 — Gate 04: Private mTLS Gateway

## 1. What problem are we solving?

Gate02 gave us a working MCP server, but a working server is not a trusted
server. Gate03 created the certificate infrastructure. Now we put an actual
security checkpoint in front of MCP: **NGINX requires the client to prove
its identity through possession of a valid private key and certificate**.
The client also validates the gateway's server certificate and hostname.

Ordinary TLS authenticates the server to the client. Mutual TLS requires
authentication in both directions. A certificate is signed public identity
information; the corresponding private key is used to prove possession,
never transmitted to the other peer as a login password.

A valid connection does not automatically mean the client may call every
MCP tool. Per-tool authorization, OAuth integration, forwarded identity
and upstream mTLS belong to later Gates. NetworkPolicy alone does not
authenticate clients. Conversely, mTLS alone cannot replace NetworkPolicy.

## 2. Architecture

```text
 p10-security-testing               p10-mcp-gateway                 p10-mcp
 +----------------------+           +---------------------+         +-------------------+
 | Approved MCP client  | TLS 1.3   | NGINX mTLS gateway  | HTTP    | MCP server        |
 | Gate03 client cert   +---------->+ ClusterIP:443       +-------->+ :8080/mcp         |
 | Client private key   |           | Pod:8443 non-root   |         | Pydantic dispatch |
 | Verifies server SAN  |           | Verifies client CA  |         +----+---------+----+
 +-----+----------------+           | + issuer/subject/  |              |         |
       |                            |   approved serial   |          Falcon    Lindworm
       +-- X direct MCP access      +---------------------+
       +-- X wrong cert
 Unapproved network probe -- X --> gateway

 Gate03: OpenBao, offline roots and two issuing CAs.
 The workload path does NOT expose or connect to the OpenBao API.
 Gate05 replaces the private plaintext gateway→MCP hop with upstream mTLS.
```

No LoadBalancer, NodePort, public IP, Ingress, external tunnel or public
endpoint. The gateway is ClusterIP only. A student accessing a private
network remotely would need an independently approved private connection
and authorization, not a public port-forward. Do not use this lab as
a public service. The only port-forward used here is the previously
approved, loopback-bound OpenBao admin ceremony when issuing leaves.

## 3. Components and explicit trust decisions

| Item | Implementation |
|---|---|
| Gateway | NGINX 1.30.9, approved digest-pinned unprivileged image |
| TLS | TLS 1.3 only, mandatory client cert |
| Service | mcp-gateway, 443 → 8443 |
| Namespace | p10-mcp-gateway |
| Service account | mcp-gateway-sa, no mounted Kubernetes token |
| Gateway cert | Infrastructure CA, serverAuth, exact gateway DNS SAN |
| Client cert | Client CA, clientAuth, exact approved DNS SAN |
| Gate03 CA trust | Validated public root/intermediate; known CA fingerprints |
| Client binding | Verified chain + exact issuer DN, subject DN and currently approved leaf serial |
| Upstream | Fixed MCP service, HTTP port 8080, no external or caller-selected target |
| Evidence | Structured gateway request logs, actual SDK receipts and negative probes |

The root is shared by both issuing CAs. Therefore a chain terminating at
the root is not enough to establish the intended role. NGINX additionally
binds the verified issuer DN, subject DN and current approved serial.
The renderer independently validates the exact DNS SAN and EKU before
installation. This is a static classroom bootstrap allowlist under the
controlled Gate03 hierarchy, **not** a general SAN parser, cryptographic
leaf fingerprint pin or dynamic user enrollment mechanism. It is not
a general-purpose per-user authorization system. The client serial is
changed only via a reviewed config update and rollout when a new leaf
is issued. Gate08 replaces manual binding with independent enrollment
and automated fresh-key rotation. The offline root must not sign
unreviewed intermediates with duplicated names.

No session cache, session tickets, early data or client keepalive here.
The short-lived lab forces fresh connections; later Gates will explicitly
bound session lifetimes and test revocation/rotation failure behavior.
No claim of CRL/OCSP enforcement in Gate04.

## 4. Prerequisites

- Gate01, Gate02 and Gate03 **live PASS** and SHA-256 sidecars, same
  GKE context and registry. Gate02 promotion cleanup done: only three
  permanent Gate02 allow rules remain (MCP egress and each backend ingress).
  Gate03 OpenBao is ready, issuer PVC retained, no added PKI network policy.
- GKE Standard recommended with enforced NetworkPolicy, restricted
  namespace Pod Security, appropriate quota, DNS and WIF as in Gate01.
  No new runtime IAM grants, Kubernetes token or cloud key.
- Python 3.12, kubectl, gcloud, Docker or approved mirror process,
  approved private registry access, OpenBao 2.7.4 ceremony from Gate03.
- Prior Gate01/02/03 packages extracted as adjacent directories to gate04.
  Gate02 pinned MCP probe image reused; no new app image required.
- Gate03 public certificate material, a genuinely expired client pair, and
  a newly issued 30m client/gateway pair. Keep private material outside
  the repo on approved encrypted storage.
- Claude Code available for source review. Never share key, token,
  unseal share, kubeconfig or raw Secret contents.
- GKE compute/PD/registry costs continue; ClusterIP does not provision a
  new public cloud load balancer.

## 5. File orientation

```text
gate04/
  config/gate04.example.json
  kubernetes/nginx.conf.template
  scripts/
    gateway_contracts.py       # typed config + certificate validations
    gate04_common.py           # prior evidence guard + manifest factories
    render_gate04.py           # read-only guarded rendering
    gateway_probe.py           # actual MCP SDK + TLS and connection negatives
    validate_gate04.py         # read-only cluster/log independent acceptance
  tests/test_gate04.py
  evidence/
  SPEECHOPS.md
  CLAUDE.md
  CLAUDE_CODE.md
  JIRA_STORIES.md
  LOCAL_VALIDATION.md
  cleanup.md
  requirements.txt
```

The generated manifests are Kubernetes JSON Lists, accepted directly by
kubectl. They contain public certificates and configuration only. They
do not contain private keys; the operator creates three TLS Secrets
separately with kubectl. Do not store Kubernetes Secret YAML in Git.

## 6. Local tests first

Use the Gate02 lock for the exact SDK/dependency closure and the Gate04
requirements. The student needs the adjacent Gate02 source for testing.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r ../gate02/requirements.lock
python -m pip install -r requirements.txt
python -m pip check
python -m unittest discover -s tests -v
```

Real local TLS tests and actual MCP SDK calls run over loopback with
disposable fixture certificates and the Gate02 apps. They do **not**
run NGINX or GKE/NetworkPolicy, and do not substitute for live validation.

## 7. Stage a genuinely expired client certificate

This is the important preparation step. Gate03 restricts leaf TTL to
30 minutes. Do NOT request an unbounded role, change the CA policy,
change the cluster clock, sign your own leaf with an offline root, or
pretend a malformed certificate proves expiration.

If you already have a Gate03 issued client pair which is genuinely
expired, use it. It must come from the same client issuing CA as Gate03
live evidence; it must have the exact SAN/EKU and matching private key.
Otherwise issue one disposable pair **at least 30 minutes before the
live test**. Use the same authorized local OpenBao admin port-forward
from Gate03, while OpenBao is unsealed and its listener cert valid.

From gate03 (use that gate's Python environment and the approved
operator terminal; paths are examples):

```bash
export PRIVATE=/secure/connected/project10-gate03
export PUBLIC="$PRIVATE/public"
export EXPIRED_DIR="$PRIVATE/gate04-expiry-fixture"
python scripts/configure_openbao.py --bootstrap-ca "$PUBLIC/bootstrap-root.crt" \
  --listener-cert "$PRIVATE/listener/listener.crt" issue-pair \
  --public "$PUBLIC" --output "$EXPIRED_DIR"
openssl x509 -in "$EXPIRED_DIR/client.crt" -noout -subject -issuer -dates
```

Read the code, mirror the image and prepare the config while the old
leaf expires. Preserve only the old client cert/key/chain as an intentional
negative fixture; the old gateway key is unused. The renderer rejects a
not-yet-expired fixture. OpenSSL check (nonzero exit is expected once expired):

```bash
openssl x509 -checkend 0 -noout -in "$EXPIRED_DIR/client.crt"
```

Issuance-token revocation is not certificate revocation. These are
temporary synthetic test identities; protect even the expired key.
Stop the Gate03 port-forward when not issuing. Never share it remotely.

## 8. Mirror a reviewed NGINX image and prepare configuration

NGINX 1.30.9 chosen for the stable branch security release of Dec 9, 2026.
Check official release notes and provenance. Use the unprivileged image
from the official nginx/nginx-unprivileged repository, or equivalent
instructor-approved image with /usr/sbin/nginx and exact version. Mirror
its reviewed architecture-specific digest into the Gate01 Artifact Registry
using an authorized registry client (not a long-lived service-account key).

```bash
export SOURCE='nginx/nginx-unprivileged@sha256:REPLACE_WITH_REVIEWED_1_30_9_DIGEST'
export DEST='REGION-docker.pkg.dev/PROJECT/REPOSITORY/nginx-unprivileged:1.30.9'
docker pull --platform linux/amd64 "$SOURCE"
docker tag "$SOURCE" "$DEST"
docker push "$DEST"
gcloud artifacts docker images describe "$DEST" --format=json
```

Choose architecture appropriate to your nodes. Use the destination digest
(full image reference) and a fresh 10-character hex run ID, not mutable
tags. The renderer checks image location and the live validator verifies
nginx -v. Digest pinning is reproducibility, not a provenance signature.

```bash
# from gate04
cp config/gate04.example.json config/gate04.local.json
python -c 'import secrets; print(secrets.token_hex(5))'
export CTX='gke_PROJECT_LOCATION_CLUSTER' # exact Gate01 context
kubectl config current-context
```

Edit config/gate04.local.json before proceeding. Use the printed new hex
run ID and exact verified image digest.

## 9. Issue the fresh pair immediately before deployment

Only after the old client cert is expired and the infrastructure is ready,
use the authorized Gate03 operator process to generate a fresh pair:

```bash
# from gate03
export FRESH_DIR="$PRIVATE/gate04-fresh-$(date -u +%Y%m%d%H%M%S)"
python scripts/configure_openbao.py --bootstrap-ca "$PUBLIC/bootstrap-root.crt" \
  --listener-cert "$PRIVATE/listener/listener.crt" issue-pair \
  --public "$PUBLIC" --output "$FRESH_DIR"
openssl x509 -in "$FRESH_DIR/gateway.crt" -noout -subject -issuer -dates -ext subjectAltName,extendedKeyUsage
openssl x509 -in "$FRESH_DIR/client.crt" -noout -subject -issuer -dates -ext subjectAltName,extendedKeyUsage
openssl verify -CAfile "$PUBLIC/root.crt" -untrusted "$PUBLIC/pki-infra.crt" -purpose sslserver "$FRESH_DIR/gateway.crt"
openssl verify -CAfile "$PUBLIC/root.crt" -untrusted "$PUBLIC/pki-client.crt" -purpose sslclient "$FRESH_DIR/client.crt"
```

Stop the local OpenBao port-forward immediately after issuance. Ensure
PUBLIC, FRESH_DIR, EXPIRED_DIR and CTX are exported in the terminal
for gate04. Never print any private key. OpenBao API is not a runtime
dependency of the Gate04 gateway.

## 10. Render and inspect (from gate04)

Use the same argument list throughout this run:

```bash
COMMON=(
  --gate01-dir ../gate01 --gate01-config ../gate01/config/gate01.local.json
  --gate01-report ../gate01/evidence/live.json
  --gate02-dir ../gate02 --gate02-config ../gate02/config/gate02.local.json
  --gate02-report ../gate02/evidence/live.json
  --gate03-dir ../gate03 --gate03-config ../gate03/config/gate03.local.json
  --gate03-report ../gate03/evidence/live.json
  --config config/gate04.local.json
  --public "$PUBLIC" --fresh-dir "$FRESH_DIR" --expired-dir "$EXPIRED_DIR"
)
python scripts/render_gate04.py "${COMMON[@]}" --output rendered
```

The renderer requires the complete linked predecessor evidence, exact
current GKE environment and namespace/policy baseline, Gate02 apps and
OpenBao deployment, actual registry digest, CA fingerprints and three
distinct leaf keys/serials as appropriate. Fresh certificates must have
more than 12 minutes remaining. It refuses existing Gate04 resources.
No cluster mutations. Inspect all six rendered groups before applying.

## 11. Network permissions

| Source | Destination | Port | Result |
|---|---|---:|---|
| Allowed run-scoped probe | Gateway | 8443 (Service 443) | Allow |
| Denied run-scoped probe | Gateway | 8443 | Egress permitted, gateway ingress denied |
| Gateway | MCP | 8080 | Allow |
| Allowed probe | MCP directly | 8080 | Deny |
| MCP | Falcon / Lindworm | 8080 | Existing Gate02 allow |
| Gateway / probe | DNS | TCP/UDP 53 | Explicit Gate01 DNS route |
| All other paths | Any | Any | Default deny |

NetworkPolicy rules select the exact namespace and pod labels. Service's
port 443 maps to Pod port 8443; NetworkPolicy references target port.
The admitted GKE CNI must enforce the path; the experiment verifies
reachability, not every possible attack path. A timeout alone does not
prove enforcement: bracket negatives with positive paths and DNS success.
A pod label is not cryptographic identity. Authorizing who can create
Pods, relabel Pods, exec or port-forward is a separate platform control.

## 12. Create leaf Secrets and deploy

Only the Gateway Pod gets the gateway key. Only the intended test Pods
get the two client keys; the denied network test gets no secrets. Public
root/intermediate certs can be stored in ConfigMaps. Never upload root
keys or OpenBao admin/recovery credentials.

Inspect context and all rendered files. Stop on failure; do not continue
blindly. If the pair expires, use cleanup.md, issue a new pair+run_id
and conduct a fresh complete experiment.

```bash
kubectl --context "$CTX" -n p10-mcp-gateway create secret tls p10-gate04-gateway-tls \
  --cert="$FRESH_DIR/gateway-chain.crt" --key="$FRESH_DIR/gateway.key"
kubectl --context "$CTX" -n p10-security-testing create secret tls p10-gate04-client-tls \
  --cert="$FRESH_DIR/client-chain.crt" --key="$FRESH_DIR/client.key"
kubectl --context "$CTX" -n p10-security-testing create secret tls p10-gate04-expired-client-tls \
  --cert="$EXPIRED_DIR/client-chain.crt" --key="$EXPIRED_DIR/client.key"

kubectl --context "$CTX" apply -f rendered/00-config.json
kubectl --context "$CTX" apply -f rendered/01-policies.json
kubectl --context "$CTX" apply -f rendered/02-gateway.json
kubectl --context "$CTX" -n p10-mcp-gateway rollout status deployment/mcp-gateway --timeout=180s
kubectl --context "$CTX" -n p10-mcp-gateway get pods,svc
kubectl --context "$CTX" -n p10-mcp-gateway exec deployment/mcp-gateway -- /usr/sbin/nginx -v
kubectl --context "$CTX" -n p10-mcp-gateway exec deployment/mcp-gateway -- /usr/sbin/nginx -t -c /etc/p10/config/nginx.conf
```

Observe ClusterIP only. Container runs on 8443 as nonroot UID/GID 10001;
it drops all capabilities, disables privilege escalation and uses read-only
root filesystem. PID and temp files live on bounded writable emptyDir,
so no root or privileged port binding is required. Gate01 SA token
automount remains disabled. TCP readiness is only connectivity, not proof
of certificate trust. Kubernetes Secrets need platform at-rest encryption,
strict RBAC and approved lifecycle; this Gate does not assert at-rest
encryption or absolute proof of key absence.

**Critical proxy details:** Gate02 verifies the Host header and implements
stateless Streamable HTTP. Gateway sends the fixed MCP service Host and
allows required MCP protocol/accept/content headers; it rejects nonempty
Origin and query arguments and strips all caller identity/bearer headers.
It uses no automatic upstream retry. This avoids duplicating a future
state-changing invocation if a response is lost.

## 13. Execute actual positive and negative probes

```bash
RUN_ID=$(python -c 'import json; print(json.load(open("config/gate04.local.json"))["run_id"])')
kubectl --context "$CTX" apply -f rendered/03-exercise.json
kubectl --context "$CTX" -n p10-security-testing wait --for=condition=complete \
  "job/p10-gate04-exercise-$RUN_ID" --timeout=210s
kubectl --context "$CTX" -n p10-security-testing logs "job/p10-gate04-exercise-$RUN_ID"

kubectl --context "$CTX" apply -f rendered/04-denied.json
kubectl --context "$CTX" -n p10-security-testing wait --for=condition=complete \
  "job/p10-gate04-denied-$RUN_ID" --timeout=210s

kubectl --context "$CTX" apply -f rendered/05-after.json
kubectl --context "$CTX" -n p10-security-testing wait --for=condition=complete \
  "job/p10-gate04-after-$RUN_ID" --timeout=210s
```

The exercise Job conducts eleven checks:
1. Trusted server identity and actual TLS1.3 connection.
2. Missing client cert rejected.
3. Untrusted self-signed client issuer rejected.
4. Genuinely expired client leaf from the correct issuing CA rejected.
5. Forged verification/DN headers with no cert rejected.
6. Wrong server hostname rejected by the client.
7. TLS 1.2 rejected.
8. Wrong HTTP Host rejected even with valid client cert.
9. Unapproved browser Origin rejected even with valid client cert.
10. Direct MCP TCP from the approved client pod times out.
11. Actual MCP SDK initialize, list five tools, get healthy simulation
    state from BOTH Falcon and Lindworm (read-only).

The separate denied Job proves a pod permitted gateway egress but not
gateway ingress cannot connect. The final Job verifies trusted TLS and
actual SDK again. DNS must resolve before timeout; reset or connection
refused is not accepted. A CNI that rejects rather than drops may need
instructor-approved alternate evidence, not weaker policy.

NGINX can reject bad client certificates after the TLS handshake when
HTTP is parsed, using internal 495/496 codes. This lab maps them to
explicit HTTP 403 messages. Some TLS library failures happen before HTTP;
only a specific expected certificate/protocol alert or hostname verification
failure passes. Timeout, reset, unrelated HTTP error or ambiguous error
does not establish certificate rejection. A missing client cert is not
proof of expiry; the actual expired cert test requires expiry-specific
verification failure. No curl -k or verify=False anywhere.

## 14. Independent acceptance and evidence

```bash
python scripts/validate_gate04.py "${COMMON[@]}" --report evidence/live.json
```

Run before the fresh credentials expire. The validator independently
checks the prior evidence and policy inventory, exact running workloads
and Secret names (not values), NGINX runtime version/config syntax,
actual Jobs and time sequence, and CA/leaf contracts. It joins client-side
probe IDs to gateway-generated request IDs and JSON logs. HTTP certificate
rejections must show no upstream contact. TLS handshake rejection may
have no access-log row: the specific TLS failure and bracketed successful
tests are required. Tool calls are read-only and four unique MCP request
IDs must match MCP dispatch/decision logs and correct backend receipts.
The NGINX request ID and MCP receipt ID are separate identifiers; the
probe report relates them by test run, not by a single body trace ID.

A sanitized access record looks like (illustrative, not live output):

```json
{
  "event": "gateway_request",
  "request_id": "gateway-generated-hex-id",
  "probe_id": "class-test-hex-id",
  "tls_protocol": "TLSv1.3",
  "client_verify": "FAILED:certificate has expired",
  "client_serial": "PUBLIC_SERIAL",
  "identity_allowed": 0,
  "status": 403,
  "upstream_status": "-",
  "duration_seconds": 0.002
}
```

No bearer keys, cert PEM, request bodies, private keys or arbitrary DN
values in structured access logging. NGINX error logs may contain other
request metadata; restrict access and send only sanitized evidence to Jira.
A declared probe ID is not an authenticated identity. Log collection is
bounded; if logs rotate or fail correlation, run a fresh experiment.
The JSON and SHA256 sidecar establish byte integrity against the known
hash, not authenticity. Retain controlled evidence and human signoff.
FAIL and INCONCLUSIVE exit nonzero. No prepopulated live PASS.

## 15. Troubleshooting

| Symptom | Check |
|---|---|
| CrashLoop / config error | Actual NGINX logs, nginx -t, /tmp mounts, UID/GID, Secret mount, resolution of MCP Service |
| TCP 443 timeout | Service port/targetPort, pod Ready, scoped ingress/egress, DNS; not automatically a certificate failure |
| 403 client_certificate_required | No client cert sent; verify mounted chain/key, never bypass client cert |
| 403 client_certificate_invalid | Chain, issuer, EKU, actual UTC expiry; inspect sanitized verification reason |
| 403 with SUCCESS | Static issuer/subject/serial mismatch or origin policy; verify approved leaf and config rollout |
| 421 | Host/SNI mismatch |
| 502 or 504 | MCP service ready, fixed upstream Host, gateway egress/MCP ingress, backend errors |
| TLS verify error | Server SAN/hostname, chain, trust, time. Never disable verification. |

## 16. Definition of Done

- Gate03 trust and eligible fresh/expired leaf fixtures reviewed.
- Restricted single-replica gateway deployed privately, mandatory TLS1.3
  client cert and correct hostname verified, no broad permissions.
- All exercise, denied and after Jobs succeeded; independent live report PASS.
- Negative cert and network attempts rejected, positive MCP receipt chains
  correlated. No real infrastructure mutation.
- Evidence recorded, SpeechOPS defended, Claude Code review completed.
- Stop/clean test Jobs, test Secrets and temporary policies. Keep gateway,
  OpenBao and backend services, preserve narrow gateway→MCP path.
- Keep stories open until instructor signoff. Gate05 introduces separate
  gateway-to-MCP mTLS; Gate08 automates short-lived certificates/key changes.

## 17. References

- [NGINX SSL module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html)
- [NGINX proxy module](https://nginx.org/en/docs/http/ngx_http_proxy_module.html)
- [NGINX releases](https://nginx.org/2026.html)
- [Official unprivileged NGINX image](https://github.com/nginx/docker-nginx-unprivileged)
- [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Kubernetes Restricted Pod Security](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [OpenBao PKI setup](https://openbao.org/docs/secrets/pki/setup/)
- [MCP Streamable HTTP specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
