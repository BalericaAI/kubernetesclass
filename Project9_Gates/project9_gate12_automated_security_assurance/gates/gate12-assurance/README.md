# Project 9 — Gate 12: Automated Security Assurance

**Epic:** [KONG-13](https://theowaf.atlassian.net/browse/KONG-13)  
**Prerequisite:** Gate 11 final PASS and instructor acceptance.  
**Goal:** Prove the security architecture works, detect drift, demonstrate recovery, and hand a reviewer reproducible evidence.

## 1. The business problem

A company cannot simply say, "We have Kong, OPA, NetworkPolicies and an AI agent, so we are secure." Installing a control does not prove it works. Authorization can regress, an extra NetworkPolicy can open a path, a certificate may no longer be valid, or an observer can silently lose evidence.

Security assurance is the process of testing the actual system against explicit expectations, documenting the results, and repeating the process when the system changes. Think of it as a security regression suite with traceable evidence.

The checker is deterministic: a PASS means the defined check completed with the expected observed results. FAIL means the evidence contradicted an expectation. INCONCLUSIVE means required evidence or prerequisites were unavailable, invalid, or incomplete. Both FAIL and INCONCLUSIVE block sign-off. AI may help an analyst understand findings, but it cannot override a failed check.

## 2. Architecture

```mermaid
flowchart TD
    A[Approved Gate 01–11 evidence + reviewed configuration] --> B[Gate 12 all_gates_checker.py]
    C[Reviewed source and expected case matrices] --> B
    B --> P[Pydantic check contracts]
    P --> L[Local Python + OPA regression]
    P --> K[Live deployment, RBAC, TLS and policy checks]
    P --> E[Real Kong → PEP → OPA → Falcon/Lindworm]
    P --> N[Live CNI isolation tests]
    P --> O[Observer correlation and PVC recovery]
    L --> R[Deterministic result aggregation]
    K --> R
    E --> R
    N --> R
    O --> R
    R --> S[JSON / Markdown / JUnit / SHA-256]
    S --> H[Instructor / human sign-off]
    R -. FAIL or INCONCLUSIVE .-> X[Stop; investigate; no GO]
```

The checker is a workstation/operator-side Python application. There is no new long-running Pod, public endpoint, service account, cloud model or additional authorization engine. Existing Gate 10 protections and Gate 11 observer stay in place. The CLI itself does not create/delete/patch/scale Kubernetes objects. It does read cluster metadata/logs, use authorized pods/exec and private port-forward, and send bounded operations to the existing **simulated** lab backends. These are powerful operator permissions, not privileges to grant the observer. Deliberate temporary Pod creation and observer replacement are separately approved manual steps.

## 3. Ten assurance invariants

| # | Invariant | Evidence |
|---:|---|---|
| 1 | Correct environment and deployment integrity | Approved GCP/GKE identity, context, namespace/pins, local tests, stable resource UIDs |
| 2 | Known authenticated consumer identity | Four active identities, exact consumer bindings, real positive and negative HTTP cases |
| 3 | Trusted identity propagation | Controlled spoof attempts, strict upstream TLS boundary tests |
| 4 | Default-deny and scoped data-driven policy | Exact release, independent 40-case fixture, real OPA strict tests and earlier compiled unsafe mutations |
| 5 | Strict PEP schemas/routing, no dispatch after deny | Local schema/transport tests, live wrong-path/method/query and independent logs |
| 6 | PDP failure and malformed response fails closed, no mutation retry | Local transport tests plus independently checked previously accepted Gate 08 outage/recovery; **not a newly injected OPA outage** |
| 7 | Allowed operations correlate to independent execution | Trace, decision, outcome and backend receipt IDs; no unexpected receipts |
| 8 | Network and API bypass blocked | 20 logical CNI paths incl. positive controls, direct PEP negative TLS, 9 OPA admin/data/metrics denials |
| 9 | Sanitized, versioned, verifiable evidence | Pydantic validation, source/plan and manifest hashes, fresh observer snapshots with provenance |
| 10 | Recovery and reproducible reporting | Exact observer replacement, same PVC/store with retained hashes, probe cleanup, linked final reports |

Gate 12 detects observed drift by comparing exact live resources, expected identity and reviewed release. Earlier local OPA mutation tests exercise deliberate bad rules in temporary directories. Never weaken a live network policy or apply an unsafe Rego mutation simply to create a dashboard alert. Gate 08 already tested an actual PDP outage in controlled conditions; repeating it here would replace approved OPA Pod UIDs and invalidate the accepted Gate 10/11 identity scope. This lab deliberately does not claim a new live PDP outage, HA, performance SLA, comprehensive threat detection or regulatory certification.

## 4. Read the directory

```text
tests/assurance/
├── README.md
├── all_gates_checker.py
├── schemas.py
├── reporting.py
├── local_suite.py
└── checks/
    ├── __init__.py
    ├── contracts.py
    ├── local.py
    └── live.py
```

The incremental ZIP is extracted at the existing Project9 root. Keep all preceding Gate files and accepted evidence. Do not deploy a directory of old YAML.

## 5. Prerequisites

- All preceding Gate 01–11 source, local reviewed config files, release files, rendered manifests, active credentials, certificates and evidence. Gate 10 temporary probes removed; one healthy Gate 11 observer and original PVC. Approved protected runtime is unchanged.
- Same approved private GKE project, cluster, kube-system UID, context, version, CNI, DNS, exact workload UIDs and artifact digests. Only the observer Pod will be replaced during this Gate.
- Exclusive disposable/student lab. Instructor reviews change window, exact namespace inventory, ownership, quota, observer/API egress, rollback procedure, authority to impersonate the observer and run scoped probes. Never run on shared or production systems.
- Python 3.11+ with the existing pinned lab dependencies; OpenSSL; installed `opa` on PATH with the **same exact stable 1.x version** as accepted Gate 04. The full test suite treats *any* skipped mandatory test as INCONCLUSIVE. Configure the CA bundle/OpenSSL/OPA and rerun rather than editing tests to force PASS.
- Authenticated `gcloud` and `kubectl`, active approved context; original private gateway TLS trust. Operator can read/exec/port-forward in the approved lab. Four active keys (Chewbacca v3, Malgus v1, HK-47 v1, Chopper v1). Gate 09's revoked v2 proof remains historical; this lab does not require retaining or replaying the revoked secret.
- Gate 11 log and evidence capacity available for all fresh requests. The lab collector fails closed on log gaps and bounds. Export accepted evidence first; stop if the collector degrades or reaches capacity. Do not clear logs or delete the PVC to get PASS.

## 6. Phase 0 — local tests and CI (no cloud access)

From the existing project root:

```bash
C=tests/assurance/all_gates_checker.py
python -m pip check
opa version
OPA_VERSION='REPLACE_WITH_APPROVED_EXACT_1_X_Y_Z'
python "$C" --phase offline --offline-opa-version "$OPA_VERSION"
```

The unit suite discovers the preceding Gates plus Gate 12 tests and counts planned/run/fail/error/skip. The OPA check builds the source policy chain with a synthetic credential in memory, runs the reviewed Gate 08 strict compile and policy tests, including `opa test --fail-on-empty`. Earlier unit tests invoke earlier OPA suites on local synthetic fixtures.

A missing executable, wrong pin, incomplete suite or skipped test cannot produce offline PASS. An offline PASS means **local-only** code and policy regression passed, not live GKE controls. CI takes this same path. No production data, GCP credentials, Kubernetes config, private keys or AI API credentials belongs on a hosted CI worker.

## 7. Phase 1 — preflight and full gateway regression

```bash
export CTX='REPLACE_WITH_APPROVED_CONTEXT'
export LAB='REPLACE_WITH_APPROVED_LAB_ID'
C=tests/assurance/all_gates_checker.py
mkdir -p build
cp requirements/gate12-config.example.yaml build/gate12-config.local.yaml
kubectl config current-context
gcloud config get-value project
```

Instructor supplies accepted Gate 11 final run ID and its independently retained SHA-256 of **sha256-manifest.txt**. Edit every required config field, including the review and approval references. `approved_isolated_lab: true` is a human assertion, not an automated claim that arbitrary clusters are safe. Do not regenerate a trusted digest from modified evidence and call it approved.

```bash
python "$C" --phase preflight --confirm-lab-id "$LAB"
PRE='REPLACE_WITH_GATE12_PREFLIGHT_PASS_RUN_ID'
PRE_SHA='REPLACE_WITH_INDEPENDENTLY_REVIEWED_MANIFEST_SHA256'
```

Stop unless PASS and instructor review. Save the run ID and digest separately. Preflight verifies the accepted Gate 01–11 chain with the Gate 11 plan and checked snapshot, validates the exact live context and protected resources, checks observer permissions and current evidence, performs the 58-case real gateway matrix and checks direct upstream and management API negative tests. It does not create a probe or replace a Pod.

The 58-case matrix consists of 40 business authorization cases plus 18 edge/rejection cases (the two revoked-key tests from Gate 09 remain historical). Expected responses:

| HTTP status | Count |
|---:|---:|
| 200 | 18 |
| 403 | 24 |
| 401 | 10 |
| 404 | 4 |
| 405 | 1 |
| 400 | 1 |
| **Total** | **58** |

Of these, 45 requests reach PEP and need exact observed trace findings. Thirteen gateway-only rejects must cause no PEP event/dispatch in the isolated test window. The 18 successful operations must have exactly 18 independent matching backend receipts. Operations such as write/restart/delete are only the existing lab's simulated effects, not actual infrastructure mutations.

## 8. Phase 2 — explicit opt-in live network assurance

Only after preflight PASS. Instructor verifies the exact kube context and Gate 10 plan; confirm the four reserved names are absent. The previously validated manifest hashes are part of the accepted prior evidence. Do not create any new privileged resources or change NetworkPolicies.

Create only the two reviewed tokenless probe SAs and Pods using the prior Gate 10 manifests. This is an approved controlled test, not a security bypass. Stop on any failure and follow cleanup.md.

```bash
kubectl --context "$CTX" create -f build/gate10/probes/gate10-chopper-sa.yaml
kubectl --context "$CTX" create -f build/gate10/probes/gate10-rogue-ops-sa.yaml
kubectl --context "$CTX" create -f build/gate10/probes/gate10-chopper-pod.yaml
kubectl --context "$CTX" create -f build/gate10/probes/gate10-rogue-ops-pod.yaml
kubectl --context "$CTX" -n security-testing wait pod/gate10-chopper --for=condition=Ready --timeout=120s
kubectl --context "$CTX" -n ops wait pod/gate10-rogue-ops --for=condition=Ready --timeout=120s
# Record exact created Pod and SA UIDs in the review record even if validation fails.
kubectl --context "$CTX" -n security-testing get pod/gate10-chopper sa/gate10-chopper -o custom-columns=KIND:.kind,NAME:.metadata.name,UID:.metadata.uid
kubectl --context "$CTX" -n ops get pod/gate10-rogue-ops sa/gate10-rogue-ops -o custom-columns=KIND:.kind,NAME:.metadata.name,UID:.metadata.uid

python "$C" --phase isolation --confirm-lab-id "$LAB" --allow-exercise \
  --previous-run "$PRE" --previous-manifest-sha256 "$PRE_SHA"
ISO='REPLACE_WITH_GATE12_ISOLATION_PASS_RUN_ID'
ISO_SHA='REPLACE_WITH_INDEPENDENTLY_REVIEWED_MANIFEST_SHA256'
```

The checker verifies both fresh probe UID and spec, uses 40 authenticated operation cases for its positive Kong path and executes the full Gate 10 network matrix independently, without relying on an object-exists test. NetworkPolicy requires a supported enforcement plugin. Rules are additive, so the exact live policy inventory is checked.

Expect 20 logical network cases: 4 allow (including the actual edge path) and 16 block. Each TCP case tests the exact approved numeric Service/Pod addresses with two new connection attempts. Positive TCP controls are repeated after negatives. An unexpected timeout on an allowed path is FAIL. An ambiguous refusal, unsupported CNI, changed source or malformed result is INCONCLUSIVE rather than proof that the path is blocked. The current PEP credential is also tested against the three unauthorized OPA management paths at the Service and both Ready replica IPs: nine denied GETs. No application event should be emitted by TCP-only tests.

The validator observes a fresh snapshot and matches each of the 40 PEP-reaching requests to independent decision/outcome/receipt evidence. Review the new run ID, digest and exact temporary Pod and SA UIDs in run-metadata.json.

## 9. Restore scope and test recovery

**Always clean up temporary probes after the isolation attempt**, even if it fails. Follow cleanup.md and verify live UIDs against the recorded reviewed resources before deleting. On FAIL/INCONCLUSIVE, stop and investigate; do not continue to final.

Keep all twelve Gate 10 NetworkPolicies, existing PEP/OPA/backend Pods and the Observer PVC. With isolation PASS, instructor approves replacing only the exact observer Pod during the approved window. Do not scale or delete any other workload. Record the previous Pod UID from the isolation metadata.

```bash
kubectl --context "$CTX" -n security-observability get pods \
  -l app.kubernetes.io/name=gate11-observer \
  -o custom-columns=NAME:.metadata.name,UID:.metadata.uid
POD='REPLACE_WITH_REVIEWED_OBSERVER_POD_NAME'
# Compare exact name AND UID with accepted isolation run before running.
kubectl --context "$CTX" -n security-observability delete pod "$POD" --wait=true
kubectl --context "$CTX" -n security-observability get pods
kubectl --context "$CTX" -n security-observability rollout status deployment/gate11-observer --timeout=180s
```

Wait for exactly one Ready replacement with a different Pod UID. Keep the claim. Deleting the PVC may delete its underlying disk, and a PVC is not a backup.

## 10. Phase 3 — final restoration and regression

```bash
python "$C" --phase final --confirm-lab-id "$LAB" --allow-exercise \
  --previous-run "$ISO" --previous-manifest-sha256 "$ISO_SHA"
FINAL='REPLACE_WITH_GATE12_FINAL_PASS_RUN_ID'
FINAL_SHA='REPLACE_WITH_INDEPENDENTLY_REVIEWED_MANIFEST_SHA256'
```

Final verifies every linked phase, absence of temporary probes, same protected UIDs and policy revision, the new observer Pod UID, same observer-owned resources/PVC/store, every previous retained record hash, current 58-case replay, trace reconstruction, and final stable runtime. Gate 08's four historical 503 outage and four historical recovery records are independently checked against the prior accepted run; local malformed-response tests provide current code-level evidence. Nothing deliberately disables OPA in this Gate.

### Expected counts (not claims of execution)

| Phase | Mandatory grouped checks | Fresh HTTP scenarios | Independent receipts | Fresh logical CNI cases | PEP-reaching traces |
|---|---:|---:|---:|---:|---:|
| Preflight | 12 | 58 | 18 | — | 45 |
| Isolation | 13 | 40 | 18 | 20 | 40 |
| Final | 13 | 58 | 18 | — | 45 |
| Total | **38** | **156** | **54** | **20** | **130** |

There are also six direct TLS/ plaintext negative cases and 27 OPA admin path GETs across the three phases. The A01 network path overlaps the authenticated operation suite. These rows, trace associations, repeated positive control TCP attempts, and local unit tests are different kinds of proof. Do not add them together as though each represents a unique test. Report actual executed counts, planned counts and partial outcomes; historical tests are not fresh live samples. Earlier architecture's approximate 240-check target was a planning estimate, not an implemented test count. Gate 12 emits stable check IDs for every phase, and reconciles exact known counts instead.

## 11. Evidence and Definition of Done

Each run writes:

```text
evidence/gate12-<lab>-<UTC>-<unique>/
├── run-metadata.json
├── gate-results.json
├── gate-report.md
├── junit.xml
├── sanitized-events.jsonl
├── observer-snapshot.json
└── sha256-manifest.txt
```

Report references link the earlier accepted run, plan, trusted manifest digest, reviewed source, exact policy revision, phase totals and observer identities. Missing checks have INCONCLUSIVE status and known planned sample counts. Exit 0 means that specific phase passed; 1 means FAIL; 2 means incomplete/INCONCLUSIVE or invalid configuration. No automated sign-off. Verify report bytes separately:

```bash
python "$C" --verify-run "$FINAL" --verify-manifest-sha256 "$FINAL_SHA"
cat "evidence/$FINAL/gate-report.md"
```

This offline verification authenticates neither authorship nor cluster state; it only checks bytes and the reported result against the trusted manifest digest, and is not a new deployment test. Keep all linked runs with their independently retained digest and review records. Never publish raw logs or keys, and treat even sanitized topology and principal IDs as internal. At minimum review evidence under the class one-year retention target; production requires appropriate protected storage, retention/backup policy, signature or attestation and independent access controls.

**Final project acceptance:**
- Local suite passes without skipped tests; actual OPA version pin and release tests pass.
- Every mandatory preflight/isolation/final check passes, and all evidence IDs and sample counts match.
- No unresolved drift, unknown execution, missing trace, degraded observer, extra policy, unexpected permission or unexpected workload.
- Temporary probes removed; independent recovery proof recorded and policies unchanged.
- Verify evidence digest chain; instructor reviews limitations and final report.
- Complete SPEECHOPS.md (≥80/100 with no critical misconception) and FINAL_SIGNOFF.md. Only then human GO.

Troubleshooting: wrong scope → stop before issuing remote tests; mismatched hashes → obtain independently reviewed evidence, never edit reports; incomplete local tests → install the approved OPA/CA/OpenSSL and fix regression; unexpected policy or owner UID → investigate and restore/reapprove the entire protected baseline; missing trace → investigate observer health and capacity. Do not force PASS by opening RBAC, modifying expected results, disabling policy enforcement or deleting evidence.

See cleanup.md for controlled restoration and cost management. GitHub Actions template in ci/ is optional and deliberately local-only. Use the final signoff template for the project demonstration, not as a fabricated compliance certificate.

References: [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/), [OPA policy tests](https://www.openpolicyagent.org/docs/policy-testing), [GitHub Actions security](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions).
