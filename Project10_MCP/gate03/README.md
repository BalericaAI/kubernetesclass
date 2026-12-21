# Project 10 — Gate 03: PKI Foundation

## 1. Why PKI before mTLS?

Your MCP server works in Gate 02. Now we need a way for two machines to
trust each other without accepting just any certificate that looks valid.

A certificate is a signed claim linking an identity to a public key. The
private key proves possession during a TLS handshake. A certificate
authority (CA) signs that claim. An issuing policy determines what identities
a caller is entitled to request. A valid certificate is not automatically
permission to call MCP tools.

Think of the offline root as the passport office's ultimate authority,
the issuing CA as the local office, and the leaf certificate as a passport.
If the root key is stolen, all downstream trust is compromised. Therefore
we keep the root private key offline and let intermediates handle routine
issuance. A short certificate lifetime limits some exposure but does not
replace authorization, revocation, or protection of keys.

## 2. Architecture

```text
 OFFLINE, disconnected                           GKE / p10-pki
 +--------------------------+                    +----------------------+
 | P-384 root CA (10 years) |                    | OpenBao 2.7.4        |
 | encrypted key, pathLen=1 |                    | TLS 1.3, Raft PVC    |
 +------------+-------------+                    | no Kubernetes token  |
              | sign public CSRs                 +----------+-----------+
              |                                             |
              +-------------------+-------------------------+
                                  |
      +---------------------------+---------------------------+
      |                                                       |
 pki-client (EC P-384)                                  pki-infra (EC P-384)
 Client issuing CA                                      Infrastructure issuing CA
 pathLen=0, internal key                                pathLen=0, internal key
      |                                                       |
 gate04-client                                         gate04-gateway
 clientAuth only                                       serverAuth only
 fixed client DNS SAN                                  fixed gateway DNS SAN
      |                                                       |
 local private key + CSR --> signed leaf                local private key + CSR
                never send private key to issuer

 Separate bootstrap trust:
 offline bootstrap root (30 days, pathLen=0)
     -> fixed OpenBao TLS server leaf (24h)
     -> private ClusterIP service / trusted local admin port-forward

 Gate 02 apps remain private and isolated; no new network-policy exceptions.
```

The ordinary PKI root and bootstrap TLS root have different keys and trust
purposes. The bootstrap TLS server leaf is the **only key intentionally
mounted in a Kubernetes Secret** in this Gate. Both CA root keys stay on
the offline host. The two issuing keys are generated inside OpenBao and
protected by its encrypted storage barrier. Public root/intermediate
certificates can be distributed; private root keys cannot.

## 3. Fixed certificate profiles

| Component | Key | Lifetime | Purpose |
|---|---|---|---|
| Offline application root | ECDSA P-384 | 10 years | CA issuance, pathLen=1 |
| Client issuing CA | ECDSA P-384 | 365 days | Client leaves, pathLen=0 |
| Infrastructure issuing CA | ECDSA P-384 | 365 days | Infrastructure leaves, pathLen=0 |
| Separate bootstrap TLS root | ECDSA P-384 | 30 days | OpenBao transport only, pathLen=0 |
| OpenBao listener TLS leaf | ECDSA P-384 | 24 hours | serverAuth only; DNS service + 127.0.0.1 IP SAN |
| Gate 04 client bootstrap leaf | ECDSA P-384 | 30 minutes | clientAuth only; agent.p10-security-testing.svc.cluster.local |
| Gate 04 gateway bootstrap leaf | ECDSA P-384 | 30 minutes | serverAuth only; mcp-gateway.p10-mcp-gateway.svc.cluster.local |
| Temporary issuance token | Not a certificate | <=10 minutes | One exact sign path |

Root/issuer durations are lab choices and not a universal enterprise
standard. UTC notBefore backdating of 30s allows small clock skew.
The key-usage/extended-key-usage and CA basic constraints are checked on
the returned certificate, not assumed from the role configuration.
The role config requests EC 384-bit keys; the exercise independently
requires the exact P-384 curve, local private-key match, and exact SAN/EKU.
A role's CSR minimum-size behavior is not by itself an exact-curve admission
control. In later enrollment a deterministic CSR validator must enforce the
full profile before issuing. Do not distribute these bootstrap sign tokens
to arbitrary callers. P-384 is conventional elliptic-curve security, not
post-quantum cryptography.

**Why 30 minutes?** Gate 03 needs enough time for students to install and
inspect leaves in Gate 04. Gate 08 implements the production-style lab
target: 7-minute leaves, generate a genuinely fresh private key about every
5 minutes, submit new CSR, atomically install cert/key, reload and prove
handshake with changed SPKI. Expiry/rotation, CRL and independent workload
enrollment are separate controls. Reissue the Gate 04 pair if it expires.

## 4. Prerequisites and costs

- Gate 01 and 02 live PASS reports + SHA-256 sidecars; same GKE project and
  cluster, approved registry, Python 3.12. Gate 02 promotion cleanup done.
  Keep three app workloads and three permanent policy exceptions (MCP
  egress and backend ingress). No direct test-client ingress remains.
- GKE Standard with network-policy enforcement, PD CSI and approved
  StorageClass such as standard-rwo. Review 10Gi disk quota/cost. OpenBao
  is one stateful lab instance with Recreate strategy, not HA or automatic
  unseal. Cluster/PD/registry/network usage costs remain.
- Python 3.12, OpenSSL 3.x for independent inspection, kubectl, gcloud,
  Docker/approved image publishing process, official OpenBao 2.7.4 CLI.
  Version 2.7.4 selected for security fixes; review advisories and approved
  image provenance. This version removed file storage, so use Raft.
- A secured offline host/VM and protected removable media (or instructor-
  controlled offline transfer) for the ceremony. Install dependencies
  before disconnecting the offline host. Do not implement the "offline"
  root on a public CI runner or a pod. Use encrypted disks and local
  filesystem permissions; Bash/Linux/WSL recommended.
- A qualified operator authorized to create the p10-pki resources and
  port-forward to this specific namespace; no new runtime IAM binding
  or workload API token. On student cluster, restricted PSS stays enforced.
- All commands below from gate03, with gate01 and gate02 adjacent. Never
  apply to production. Claude Code assistance is for review only.

## 5. The files

```text
gate03/
  config/gate03.example.json
  kubernetes/openbao.hcl
  policies/                 # matching human-readable ACL and role examples
  scripts/
    pki_contracts.py        # exact crypto/identity settings and checks
    ceremony.py             # disconnected root and CSR signing
    bao_api.py              # TLS1.3 API client, pinned public listener
    configure_openbao.py    # explicit admin stages and short-lived issuance
    gate03_common.py        # previous evidence + GKE guard and manifests
    render_gate03.py        # read-only render
    tls_proof.py            # actual TLS1.3 loopback verification
    validate_gate03.py      # cluster/API/certificate checks and evidence
  tests/test_pki.py
  evidence/
  SPEECHOPS.md
  CLAUDE.md
  CLAUDE_CODE.md
  JIRA_STORIES.md
  LOCAL_VALIDATION.md
  cleanup.md
  requirements.txt
```

## 6. Prepare both Python environments

On each trusted host install the same dependencies from the lab
requirements file. Review your organization's package hashes and allowlist.
Root ceremony uses cryptography; no network call is made by that script.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

Use a **private encrypted directory outside the project** for ceremony
and leaf material; not a synced repo, shared folder, or AI context. Keep
public material in a separate directory. The example paths below assume
you create those directories on the appropriate hosts. Use a new directory
for each ceremony/issuance; the scripts intentionally refuse overwrite.

## 7. Offline root ceremony

On the disconnected host only:

```bash
umask 077
export OFFLINE_ROOTS=/secure/offline/project10-roots
python scripts/ceremony.py init-roots "$OFFLINE_ROOTS"
```

Enter distinct strong passphrases interactively. Two encrypted root keys
and their public certificates are created. Record the two public SHA-256
fingerprints with the instructor and back up keys/passphrases separately
under approved offline procedures. Never transfer either .key file.

On the connected operator workstation, create a local ECDSA key and CSR.

```bash
umask 077
export PRIVATE=/secure/connected/project10-gate03
export PUBLIC="$PRIVATE/public"
mkdir -p "$PUBLIC"
python scripts/ceremony.py listener-csr "$PRIVATE/listener"
```

Transfer only listener.csr to the offline host through your approved process.
On the offline host sign the fixed listener profile, independently review the
CSR fingerprint and intended service name:

```bash
python scripts/ceremony.py sign-listener "$OFFLINE_ROOTS" /transfer/listener.csr /transfer/listener.crt
```

Copy **only** listener.crt to the connected "$PRIVATE/listener/" directory
and the two public root.crt and bootstrap-root.crt to "$PUBLIC/". Verify
fingerprints against the ceremony record. The listener key remains at
"$PRIVATE/listener/listener.key". Bootstrap root never signs application
leaves, and the application root never signs the listener.

## 8. Prepare the approved OpenBao artifact

Use your approved OpenBao **2.7.4** image, e.g. the official image
openbao/openbao:2.7.4. Verify release and digest, security scan and mirror
to the existing Gate01 Artifact Registry; use approved image provenance.
The exact digest must be in your registry and must correspond to
OpenBao 2.7.4. The manifest directly executes /usr/bin/bao with explicit
server config, bypassing image defaults (which may start a dev server).
No dev mode, no default dev token.

Example mirror workflow (replace placeholders; authenticated via approved
registry login, not SA keys; ensure the mirrored architecture matches nodes):

```bash
export SOURCE='openbao/openbao@sha256:REPLACE_WITH_REVIEWED_2_7_4_DIGEST'
export DEST='REGION-docker.pkg.dev/PROJECT/REPOSITORY/openbao:2.7.4'
docker pull --platform linux/amd64 "$SOURCE"
docker tag "$SOURCE" "$DEST"
docker push "$DEST"
gcloud artifacts docker images describe "$DEST" --format=json
```

Use the destination digest, not the tag, inside config/gate03.local.json.
Set storage_class to the verified GKE PD CSI class.

```bash
cp config/gate03.example.json config/gate03.local.json
export CTX='gke_PROJECT_LOCATION_CLUSTER'  # replace exactly
kubectl config current-context
python scripts/render_gate03.py \
  --gate01-dir ../gate01 --gate01-config ../gate01/config/gate01.local.json \
  --gate01-report ../gate01/evidence/live.json \
  --gate02-dir ../gate02 --gate02-config ../gate02/config/gate02.local.json \
  --gate02-report ../gate02/evidence/live.json \
  --config config/gate03.local.json --output rendered \
  --listener-dir "$PRIVATE/listener" --bootstrap-ca "$PUBLIC/bootstrap-root.crt"
```

The renderer requires actual previous PASS reports and correct hashes,
checks the post-Gate02 policy baseline, ready apps, registry digest and
storage class. It checks that the listener cert matches its key and the
bootstrap root, and refuses to overwrite an existing issuer/PVC/Secret.
It generates three JSON manifest groups; review before applying.

## 9. Deploy OpenBao in p10-pki

The PVC stores Raft data and a protected audit file. ConfigMap specifies TLS
1.3, no UI, single-node Raft, no unsafe API audit creation, and declarative
audit logging. The restricted non-root pod uses a writable PVC, /tmp,
read-only root filesystem with minimal Linux privileges and disabled
Kubernetes SA token. mlock is disabled for Raft/container compatibility;
do not enable swap on these nodes. Review node memory, encrypted PD,
Kubernetes Secret at-rest protection and least privilege separately.

Create only the bootstrap listener Secret; no CA root or issuing CA key:

```bash
kubectl --context "$CTX" -n p10-pki create secret tls openbao-listener-tls \
  --cert="$PRIVATE/listener/listener.crt" --key="$PRIVATE/listener/listener.key"
kubectl --context "$CTX" apply -f rendered/00-storage-config.json
kubectl --context "$CTX" apply -f rendered/01-service.json
kubectl --context "$CTX" apply -f rendered/02-openbao.json
kubectl --context "$CTX" -n p10-pki get pods,svc,pvc
```

Pod may be Running but 0/1 Ready: OpenBao is uninitialized/sealed, so
readiness intentionally fails. PVC must bind. Do not remove the readiness
check or keep restarting the pod. If it cannot access PVC or TLS secret,
inspect Events and sanitized logs; do not change runAsNonRoot/drop ALL,
disable TLS, or grant broad RBAC.

There is no new NetworkPolicy allow rule. OpenBao is a private ClusterIP
with inbound/outbound application paths denied by Gate01's policy.
For this **bootstrap ceremony only**, the approved Kubernetes operator
uses a loopback-bound port-forward directly to the running Pod.

Terminal A (after confirming the context, one running pod, and specific name):

```bash
kubectl --context "$CTX" -n p10-pki get pods -l app=openbao,managed-by=gate03
# Replace with actual pod name, even if it is Running 0/1 Ready.
kubectl --context "$CTX" -n p10-pki port-forward --address 127.0.0.1 pod/ACTUAL_OPENBAO_POD 18200:8200
```

This is a privileged Kubernetes admin path, not workload network access.
Port-forward does not establish NetworkPolicy enforcement or authenticate the
caller to OpenBao. RBAC to pods/portforward must be restricted; stop the
forward after ceremonies/tests. Do not bind 0.0.0.0, create public service,
or tunnel the API to remote clients.

Terminal B:

```bash
python scripts/configure_openbao.py --bootstrap-ca "$PUBLIC/bootstrap-root.crt" \
  --listener-cert "$PRIVATE/listener/listener.crt" check-listener
```

Must verify the pinned listener cert, SAN, bootstrap CA and TLS1.3.
Keep the same terminal config and verify your port-forward bound only
loopback. If wrong certificate or connection error, stop.

## 10. Initialize and unseal once

This is an instructor/PKI operator task. Use the verified OpenBao 2.7.4 CLI
on the connected workstation. Use an encrypted volume outside the repo for
initialization output; this output is highly sensitive. Never paste it into
ChatGPT, Claude Code, Jira, Slack, kubectl arguments, or logs.

```bash
umask 077
export BAO_ADDR=https://127.0.0.1:18200
export BAO_CACERT="$PUBLIC/bootstrap-root.crt"
export BAO_DISABLE_REDIRECTS=true
export BAO_TOKEN_PATH="$PRIVATE/no-token-helper"
export NO_PROXY=127.0.0.1
unset BAO_TOKEN VAULT_TOKEN BAO_SKIP_VERIFY VAULT_SKIP_VERIFY
unset BAO_CAPATH VAULT_CAPATH BAO_CLIENT_CERT BAO_CLIENT_KEY VAULT_CLIENT_CERT VAULT_CLIENT_KEY
bao version
bao status                  # exit 2 when sealed; expected before init
# Run only when status explicitly says Initialized=false, and file does not exist:
test ! -e "$PRIVATE/init.json" && (set -o noclobber; bao operator init -format=json -key-shares=3 -key-threshold=2 > "$PRIVATE/init.json")
```

Initialize exactly once. An existing initialized PVC is not a blank cluster.
Securely distribute shares to separate custodians; root token to authorized
operator vault. An enterprise ceremony should encrypt shares at generation
with separate custodian PGP keys. For this disposable classroom lab, the
initial JSON temporarily holds all shares and root token in one protected
file—split immediately per instructor policy and remove the temporary
bundle via approved secure storage lifecycle procedures; deleting a file
on SSD is not a guarantee of secure erasure. Never sync the bundle.

Two authorized custodians enter their shares through hidden prompts:

```bash
bao operator unseal
bao operator unseal
bao status
kubectl --context "$CTX" -n p10-pki rollout status deployment/openbao --timeout=180s
```

Do not pass shares on command line. Sealing/unsealing OpenBao is different
from CA trust. The initialization/unseal shares protect the storage barrier;
the offline application root key signs CA certificates. These are entirely
different keys. On restart of the PVC-backed single instance, manually unseal
again. Keep the initial root token under offline/custodian control only for
bootstrap/admin operations, never as a workload Secret, persistent local token
helper, or agent credential. Revoke root when no longer required and implement
a controlled admin/recovery process before using in production.

## 11. Generate two intermediates in OpenBao

Each issuing key is generated inside its independent PKI engine. The
script uses the operator token only after explicit confirmation and secure
interactive input. The token is not printed, exported, or written.

```bash
python scripts/configure_openbao.py --bootstrap-ca "$PUBLIC/bootstrap-root.crt" \
  --listener-cert "$PRIVATE/listener/listener.crt" generate --csrs "$PRIVATE/issuer-csrs"
```

Only pki-client.csr and pki-infra.csr cross the offline boundary. Review
their subject and public key fingerprints with the instructor. On the offline
host (paths are specific to that offline host):

```bash
python scripts/ceremony.py sign-issuers "$OFFLINE_ROOTS" /transfer/issuer-csrs /transfer/signed
```

Copy only pki-client.crt and pki-infra.crt to connected "$PUBLIC/". No
issuer private keys leave OpenBao; the offline root key never enters it.

```bash
python scripts/configure_openbao.py --bootstrap-ca "$PUBLIC/bootstrap-root.crt" \
  --listener-cert "$PRIVATE/listener/listener.crt" configure \
  --public "$PUBLIC" --csrs "$PRIVATE/issuer-csrs"
```

The configure phase checks the signatures, path length, distinct keys and
CSR match, imports only public certificate chains, selects the correct
default issuer in each mount, enables internal AIA/CRL URLs, installs
the two fixed roles and separate sign-only ACLs. No root generation or
root key import to OpenBao. The AIA/CRL endpoints are not reachable from
workloads yet, and revocation validation isn't enabled at this Gate;
future Gates must set approved network routes and full CRL/expiry controls.

No automatic retry or destructive rollback. If a phase is partial, inspect
the existing mount, issuer and config with the operator before proceeding.
Never disable a mount to "fix" a failed ceremony; that can destroy issuer
keys and revoke trust for dependent applications.

## 12. Understand roles versus policies

Look in policies/. For example, pki-client/sign/gate04-client is the only
signing path for the client token. The path policy allows exactly a CSR and
fixed common_name; no supplied TTL, alt_names, issuer override, IP SAN,
or arbitrary endpoint. The role ignores CSR-provided names, uses the
approved CN as DNS SAN, allows no wildcard/IP names, and specifies
clientAuth only. The gateway role has a different path, mount and serverAuth.

The token is short-lived, non-renewable and has no default policy. It
cannot directly ask OpenBao to generate private keys via /issue or request
arbitrary signing through /sign-verbatim. These are bootstrap operator-
mediated synthetic identities, not OAuth/workload identity enrollment.
The CA's issuance restrictions don't automatically make a certificate
proof of who is using an MCP tool. Later gates establish identity policy.

## 13. Validate actual issuance and trust

```bash
python scripts/validate_gate03.py \
  --gate01-dir ../gate01 --gate01-config ../gate01/config/gate01.local.json \
  --gate01-report ../gate01/evidence/live.json \
  --gate02-dir ../gate02 --gate02-config ../gate02/config/gate02.local.json \
  --gate02-report ../gate02/evidence/live.json \
  --config config/gate03.local.json \
  --bootstrap-ca "$PUBLIC/bootstrap-root.crt" \
  --listener-cert "$PRIVATE/listener/listener.crt" --public "$PUBLIC" \
  --report evidence/live.json
```

Unlike Gate02's read-only validator, Gate03 intentionally creates and
revokes ephemeral scoped test tokens, requests synthetic certs and tests
deliberately unauthorized issuance. It never creates cluster resources
or writes the test leaf private keys into evidence. Token revocation
does **not** revoke certificates previously issued by that token.
The test certificates expire and their in-memory keys are discarded;
temporary TLS test files are removed at the end of each handshake.
Use the instructor-approved disposable CA and cluster only.

Checks:
- Previous gate evidence + post-cleanup baseline, exact OpenBao configuration,
  PVC, private Service, actual Pod hardening and secret name inventory.
- TLS1.3 pinned OpenBao listener, version, active/unsealed state, Raft
  single voter and audit-device configuration.
- Offline public root and two distinct intermediates; each issuing mount has
  one internal key, default issuer matches signed intermediate, no offline
  root signing key in the known mount inventory. This is bounded evidence,
  not proof of absence of every possible key copy. Review the offline
  ceremony and Kubernetes admin access independently.
- Exact role/ACL readback; two valid certs with exact SAN, EKU, P-384 SPKI,
  bounded validity, signature, and local key match.
- For each token: unauthenticated request, cross-role, wrong name, arbitrary
  TTL/extra SAN/IP, missing CN, issue endpoint, sign-verbatim, alternate
  issuer endpoint, smaller curve, injected CSR SANs, revoked token.
- Actual loopback TLS1.3 bidirectional handshake with issued leaves, then
  rejects missing certificate, unknown issuer, wrong client EKU and server
  hostname mismatch; successful handshake again after failed tests.

The loopback handshake is intentionally not NGINX or MCP yet. Both client
and infrastructure intermediates share the application root; trusting
the root alone is not sufficient to distinguish issuing authorities. Gate04
must additionally enforce approved issuer/identity and purpose, and Gate05
must independently verify infrastructure identities. The test validates
PKI, not perimeter authorization.

Inspect sanitized evidence/live.json and .sha256. Never publish private
keys, tokens, raw API responses, full cluster Secret content, or audit
files. SHA256 shows byte integrity against a known hash, not authenticity.
PASS requires all actual tests; FAIL or INCONCLUSIVE exits nonzero.
Instructors review before promotion. No example/live PASS is prepopulated.

## 14. Create Gate04 leaf material only when ready

Do not use the transient test keys. Request a fresh short-lived pair from
OpenBao on the secure workstation just before Gate04; use a new output
directory every time. Review Gate04's specific installation instructions
before copying certs. No long-lived issuance token left behind.

```bash
python scripts/configure_openbao.py --bootstrap-ca "$PUBLIC/bootstrap-root.crt" \
  --listener-cert "$PRIVATE/listener/listener.crt" issue-pair \
  --public "$PUBLIC" --output "$PRIVATE/gate04-$(date -u +%Y%m%d%H%M%S)"
```

Each pair has a local .key, leaf .crt and leaf+issuing-chain .crt.
For independent OpenSSL inspection, set LEAF_DIR to the just-created pair
directory:

```bash
openssl x509 -in "$LEAF_DIR/client.crt" -noout -subject -issuer -serial -dates -ext subjectAltName,extendedKeyUsage
openssl verify -CAfile "$PUBLIC/root.crt" -untrusted "$PUBLIC/pki-client.crt" -purpose sslclient "$LEAF_DIR/client.crt"
openssl verify -CAfile "$PUBLIC/root.crt" -untrusted "$PUBLIC/pki-infra.crt" -purpose sslserver "$LEAF_DIR/gateway.crt"
# Incorrect purpose: must fail.
openssl verify -CAfile "$PUBLIC/root.crt" -untrusted "$PUBLIC/pki-client.crt" -purpose sslserver "$LEAF_DIR/client.crt"
# Public key fingerprint only; do not print the private key.
openssl x509 -in "$LEAF_DIR/client.crt" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256
```
 The
public root certificate lives in "$PUBLIC/root.crt". The identity, issuer,
EKU and key match must be checked on each issue. Do not re-use private
keys; execute issue-pair again when required. Leaf lifetime 30m, not the
later 7m operational profile. **Gate04 will establish the actual gateway
mTLS handshake.** Gate08 will replace manual enrollment with independently
authenticated short-lived workload CSR enrollment/rekey. No change to
MCP's currently private internal HTTP in Gate03.

## 15. Definition of Done

- All Gate03 live checks pass, sanitized JSON and hash retained.
- Offline encrypted root custody verified by human review; never upload
  roots or unseal shares to cluster. OpenBao keys internal.
- Successful/rejected certificate and issuance behavior demonstrated.
- SpeechOPS and Claude Code tasks completed without sharing secrets.
- Update Jira stories with public metadata and sanitized evidence.
- Stop port-forward; retain protected issuer PVC, Deployment, service,
  public CA material and restricted network baseline for Gate04.
- Discuss failure of single-node PKI, backup/restore, root compromise,
  root/token recovery and key rotation.

## 16. References

- [OpenBao PKI setup](https://openbao.org/docs/secrets/pki/setup/)
- [OpenBao PKI role considerations](https://openbao.org/docs/secrets/pki/considerations/)
- [OpenBao 2.7 release notes](https://openbao.org/community/release-notes/2-7-0/)
- [OpenBao Raft storage](https://openbao.org/docs/configuration/storage/raft/)
- [OpenBao TCP listener](https://openbao.org/docs/configuration/listener/tcp/)
- [Declarative audit](https://openbao.org/docs/configuration/audit/)
- [OpenBao policies](https://openbao.org/docs/concepts/policies/)
- [OpenBao operator init](https://openbao.org/docs/commands/operator/init/)
