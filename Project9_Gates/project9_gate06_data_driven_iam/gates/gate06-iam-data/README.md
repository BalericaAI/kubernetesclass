# Project 9 — Gate 06: Data-Driven IAM

**Two Kingdoms, One Law** · Epic [KONG-7](https://theowaf.atlassian.net/browse/KONG-7)  
**Prerequisite:** instructor-accepted Gate 05 final and cleanup.  
**Estimated lab time:** 2–4 hours, excluding prerequisite repair.  
**Outcome:** versioned, validated IAM data; prove grant, revoke and restore on the two private OPA replicas without changing the policy code between those IAM releases.

## 1. Why data-driven authorization?

Imagine a company hires ten employees every week. Do you want the security engineers rewriting their application code ten times per week?

No. The code describes the rules. Data describes who currently has which privileges. The company can add, remove or change a reviewed assignment without changing the policy algorithm. The business benefits are more predictable onboarding, offboarding and privilege reviews, smaller changes, clearer audits and repeatable delivery.

Gate 05 put the permissions and identity assignments in Rego. Gate 06 puts the identity assignments in data. Rego retains the role-to-operation permission rules, request validation, default deny and scoped lookup. This is not a replacement for a corporate identity provider. Kong authentication was established earlier; the future Python PEP must bind the verified caller to the trusted principal in the request. OPA's bearer token identifies the decision client, not that human. Do not expose the intermediate platform to untrusted users.

No LLM may grant access. Pydantic is a schema validation library, not an AI agent. Agents later suggest changes, but independently reviewed deterministic validation and policy evaluation control them.

## 2. Architecture

```mermaid
flowchart TD
    H[Reviewed IAM change] --> D[Scoped IAM JSON]
    D --> V[Strict Pydantic validation]
    V -->|Malformed| X[Reject before release]
    V -->|Valid| T[OPA compile and independent regression]
    T -->|Pass and instructor approval| C[Immutable versioned ConfigMap]
    C --> R1[OPA replica 1]
    C --> R2[OPA replica 2]
    Q[Approved synthetic test decision client] --> S[Private HTTPS Service]
    S --> R1
    S --> R2
    R1 --> B[Boolean decision]
    R2 --> B
    P[Future trusted PEP] -. Gate 07 .-> S
```

Existing namespace policy-system; Deployment opa-runtime; ClusterIP opa-runtime-service:8181. No new permanent workload, cluster, cloud database or AI API. The previous TLS trust, image digest, service credential and security context remain unchanged. The versioned ConfigMaps are small, reviewed immutable snapshots. Do not recursively load policies/rego or policies/data: multiple Gate variants intentionally share the same package and document namespace.

## 3. Chopper joins the kingdoms

| Principal | Falcon | Lindworm |
|---|---|---|
| chewbacca | operator | none |
| darth-malgus | none | operator |
| hk-47 | auditor | auditor |
| chopper | operator | auditor |

| Operation | Required method | Operator | Auditor | No binding |
|---|---|---|---|---|
| read | GET | Allow | Allow | Deny |
| status | GET | Allow | Allow | Deny |
| write | POST | Allow | Deny | Deny |
| restart | POST | Allow | Deny | Deny |
| delete | DELETE | Deny | Deny | Deny |

The baseline matrix is 4 identities × 2 kingdoms × 5 operations = 40 cases, exactly 18 allow / 22 deny. Deletion is always denied. There is no global role, wildcard, inheritance, self-assigned administrator or role asserted by the user.

### IAM document

```json
{
  "schema_version": "1",
  "data_version": 1,
  "bindings": {
    "chewbacca": {"falcon": "operator"},
    "darth-malgus": {"lindworm": "operator"},
    "hk-47": {"falcon": "auditor", "lindworm": "auditor"},
    "chopper": {"falcon": "operator", "lindworm": "auditor"}
  }
}
```

The learner can read the JSON without understanding Rego. The scope names are the resource identifiers in the existing input contract, not new Kubernetes RBAC roles. The identity names are synthetic canonical identifiers, not production employee directories. A real enterprise PEP must derive an immutable, issuer-qualified subject from authenticated context, not trust a caller-provided username.

Review policies/rego/gate06/authz.rego. The decisive lookup is:

```rego
default allow := false

allow if {
    valid_input
    valid_iam
    role := data.iam.bindings[input.principal][input.resource]
    input.operation in permissions[role]
}
```

The strict input contract still has six fields: schema_version, trace_id, principal, resource, operation, method. Adding role, admin, groups, or any other field denies. Missing roles or scope produce default false. Rego also validates the IAM data shape and grant values as defense in depth; the Python boundary rejects non-canonical JSON such as duplicate keys and numeric coercion that Rego cannot distinguish after parsing.

## 4. The revocation experiment

| Release | Chopper Falcon | Chopper Lindworm | Matrix outcome |
|---|---|---|---|
| Gate 05 (before) | None | None | 12 allow / 28 deny when testing 40 combinations |
| IAM v1 baseline | Operator | Auditor | 18 allow / 22 deny |
| IAM v2 revoked | Operator | None | 16 allow / 24 deny |
| IAM v3 restored | Operator | Auditor | 18 allow / 22 deny |

Only Chopper's Lindworm read and status change from true to false on revocation. All other 38 cases are unchanged. The final v3 restoration requires distinct instructor approval, just as a new business access grant would. Data version increases even when assignments return to their previous state. Rego and the API policy are byte-identical across all three releases; the canonical data and content-addressed policy revision change. Test fixtures stay outside the deployment.

**Never automatically restore a revoked grant.** In failure recovery, the supplied emergency rollback goes to the original Gate 05 policy, which knew nothing of Chopper, so it cannot inadvertently regrant his removed access. This is an instructor-approved lab procedure only; enterprise rollback must account for all revocations and current entitlement state.

## 5. Prepare the student environment

Extract the ZIP after Gate 05 into the project root. No previous Gate file is overwritten. Keep accepted Gate 01–05 evidence, release directories, verified CA, Gate 04 decision token and configuration; do not regenerate credentials.

- Local Python 3.12 and Pydantic v2, approved exact OPA v1 CLI/image digest, kubectl, gcloud.
- Approved disposable GKE environment; not a production rollout. Gate 04 runtime uses Recreate, so stop traffic and coordinate an exclusive window. Each transition can temporarily make the PDP unavailable.
- Approved operator permissions to create the three exact ConfigMaps, patch the existing Deployment, create/list/delete the temporary Secret/Probe SA/Pods, read logs and port-forward each exact OPA Pod. Do not expand RBAC or disable Gatekeeper.
- Keep all local build and evidence files private. Never print private token/TLS data or upload it to Jira.

```bash
cd Project9_OPA_Runtime
kubectl config current-context
gcloud config get-value project
opa version
CTX='REPLACE_APPROVED_CONTEXT'
LAB_ID='REPLACE_APPROVED_LAB_ID'
umask 077
python3 -m venv .venv
source .venv/bin/activate
# Use an instructor-approved package source and version.
python -m pip install -r requirements/gate06-requirements.txt
python -c 'import pydantic; print(pydantic.__version__)'
cp requirements/gate06-config.example.yaml build/gate06-config.local.yaml
python -m unittest discover -s tests/unit -p 'test_gate06_*.py'
```

The dependency file is a v2 compatibility range for the lab, not a production lockfile. In a company approve and pin exact versions, hash-lock dependencies and review package vulnerabilities. Record installed versions in the change record. Windows students should use WSL or equivalent private ACLs.

Edit build/gate06-config.local.yaml with accepted final Gate 05 run ID, instructor signoff reference and IAM change approval reference encompassing the baseline, revocation and separately authorized restoration. Gate 04/05 configs remain unchanged.

## 6. Pydantic validation — test the boundary

Read gates/gate06-iam-data/iam_schema.py. It rejects:
- Nonobject or malformed JSON, duplicate keys at any depth, non-UTF-8, nonfinite JSON constants, input larger than 64 KiB.
- Unexpected fields, incorrect schema_version, noninteger/boolean/string/float data_version, unsupported version range.
- Invalid identity slugs, more than 100 identities, unrecognized kingdom names or wildcard, unrecognized roles, arrays instead of scope maps.
- In this lab, the baseline must have the four approved identities, the three versions must be 1,2,3, revocation must change only Chopper's Lindworm binding, restoration must exactly restore the baseline bindings.

The reusable Pydantic model supports approved new principal slugs and empty binding maps; the lab-specific sequence and independent matrix freeze this exercise's expected population. The constraints are deliberately simple. If future identity names are added, extend the reviewed test oracle and change process.

Inspect schema manually in Python:

```bash
PYTHONPATH=gates/gate06-iam-data python -c 'from iam_schema import IAMData; import json; print(json.dumps(IAMData.model_json_schema(),indent=2))'
```

The unit tests exercise the actual Pydantic parser. A forged role string must not pass. Schema validation does not prove that a valid assignment is authorized by the organization; review and independent expected matrix remain essential.

## 7. Build all three releases locally

```bash
python policies/release/release_gate06.py
```

Builder loads and verifies Gate 05 final evidence and prior releases, validates three IAM JSON source documents, constructs three content-addressed releases and runs the **actual pinned OPA CLI**:

1. Strict compilation of each release.
2. Independent 40-case matrix of actual loaded IAM data for each version.
3. Revocation and restoration regressions for all 40 cases using independent expected fixtures and OPA test-only data replacements.
4. 16 malformed decision requests, ten invalid IAM document fixtures, Gate 04 API authorization regressions.
5. Mutate default deny into default allow; compile and prove the test suite fails.
6. Mutate scoped role lookup into a constant operator; compile and prove the suite fails.

Temporary mutants never enter the cluster. A failing compiler alone does not satisfy mutation tests. No test fixture or metadata is loaded by OPA in Kubernetes; only authz.rego, api_authz.rego and data.json are mounted. Data contains IAM, previous revision, token verifier, release metadata fields. Never includes the raw token.

Output: build/gate06/releases/{baseline,revoked,restored}/. Each stage contains three runtime files and release-metadata.json. SHA-256 content revision binds source, data and previous revision, not a digital signature or a substitute for approval.

## 8. Preflight and render

```bash
python gates/gate06-iam-data/validate.py --phase preflight
python gates/gate06-iam-data/render.py
```

Require automated preflight PASS and instructor acceptance. Record the printed run ID (directory basename) as PRE below. The validator proves the original Gate 05 release is current, accepted namespace, deployment/Service/SA/CM identities and exact Ready EndpointSlice targets unchanged/valid; 136 per-replica read-only HTTPS cases show no Chopper access. It verifies all three OPA release test suites and unused release/probe names.

Renderer writes build/gate06/manifests/{baseline,revoked,restored}/:
- opa-config.yaml — each immutable ConfigMap.
- deployment-cutover.json — tests Deployment UID, policy volume name, previous CM name/revision, then patches only CM and revision.
- emergency-gate05-rollback.json — guarded direct rollback to the retained Gate 05 policy.
- gate06-probe-sa.yaml, gate06-probe.yaml, plan.json — per-stage probe and fresh run binding.

Review generated manifests privately. They are JSON (valid YAML where named .yaml). The helper renders only; it does not apply. This guard covers the relevant fields, not every possible concurrent change, so maintain exclusive control of the deployment window.

## 9. Create temporary probe Secret once

After preflight and exact context/project/ownership review:

```bash
(
  set -e
  kubectl --context "$CTX" -n security-testing create secret generic gate06-opa-probe-token \
    --from-file=token=build/gate04/decision-client.token
  kubectl --context "$CTX" -n security-testing label secret gate06-opa-probe-token \
    app.kubernetes.io/part-of=project9-opa-runtime daneel.lab/id="$LAB_ID"
)
```

Ensure no name collision and document the created Secret UID without reading its data. Credential is mounted read-only only in temporary probes; never automatically grant new accounts access to it.

## 10. Controlled transitions — baseline, revoked, restored

**Do not run all three in a loop.** Instructor approval and passing stage evidence are required between actions. No real backend operation is dispatched. Keep business traffic paused. Verify context and review the exact stage before each use. Define this shell function in your current interactive shell to avoid repetitious commands:

```bash
deploy_iam_stage() (
  set -eu
  STAGE="$1"
  case "$STAGE" in baseline|revoked|restored) ;; *) echo "Invalid stage"; exit 2;; esac
  D="build/gate06/manifests/$STAGE"
  kubectl --context "$CTX" create --dry-run=server -f "$D/opa-config.yaml"
  kubectl --context "$CTX" create -f "$D/opa-config.yaml"
  kubectl --context "$CTX" -n policy-system patch deployment opa-runtime --type=json \
    --patch-file "$D/deployment-cutover.json" --dry-run=server -o name
  kubectl --context "$CTX" -n policy-system patch deployment opa-runtime --type=json \
    --patch-file "$D/deployment-cutover.json"
  kubectl --context "$CTX" -n policy-system rollout status deployment/opa-runtime --timeout=180s
  for f in gate06-probe-sa.yaml gate06-probe.yaml; do
    kubectl --context "$CTX" create --dry-run=server -f "$D/$f"
    kubectl --context "$CTX" create -f "$D/$f"
  done
  kubectl --context "$CTX" -n security-testing wait --for=jsonpath='{.status.phase}'=Succeeded \
    "pod/gate06-opa-service-probe-$STAGE" --timeout=120s
)
```

If any command fails, stop. Do not blindly rerun after a partial creation/patch. Check state, review evidence and use controlled recovery. The function does not grant permission to deploy; a cluster admin could skip steps, which is why stage evidence and human change review are required.

### 10A. Baseline — Chopper joins

```bash
PRE='REPLACE_PASSING_GATE06_PREFLIGHT_RUN_ID'
# Instructor approves baseline:
deploy_iam_stage baseline
# Only after successful rollout/probe:
python gates/gate06-iam-data/validate.py --phase baseline --previous-run "$PRE"
```

Expect 18 allow and 22 deny per 40-case matrix. Chopper may restart Falcon, read Lindworm but not modify it. Record successful baseline run ID as BASE.

### 10B. Revoke only Lindworm access

Review policies/data/gate06/iam.revoked.json versus iam.json. Source code remains unchanged.

```bash
BASE='REPLACE_PASSING_GATE06_BASELINE_RUN_ID'
# Instructor approves revocation and confirms baseline evidence:
deploy_iam_stage revoked
python gates/gate06-iam-data/validate.py --phase revoked --previous-run "$BASE"
```

Expected 16 allow / 24 deny. Chopper still restarts Falcon; both Lindworm reads/status are denied; all other decisions unchanged. Record passing revoked run ID as REVOKED. This is deterministic, versioned privilege removal, not session token invalidation or propagation of identity-provider group membership.

### 10C. Restore — new approved grant, not automatic rollback

Only after the instructor explicitly approves regrant:

```bash
REVOKED='REPLACE_PASSING_GATE06_REVOKED_RUN_ID'
deploy_iam_stage restored
python gates/gate06-iam-data/validate.py --phase final --previous-run "$REVOKED"
```

Expect 18 allow / 22 deny again. IAM version is 3, not 1, and the policy revision differs even though assignments equal the original. The final validator requires the chain of passing predecessor evidence and proves all prior ConfigMap UIDs/content remain intact. Active Ready replica identities must differ from the immediate predecessor. The probes are checked against the exact plan, CA, named service and source; per-replica localhost port forwards verify both independently.

### Planned HTTPS validation

| Cases | Per replica | Both + Service |
|---|---:|---:|
| 40 baseline/revoked/restored decisions | 40 | 80 |
| Malformed requests | 16 | 32 |
| Additional Service decisions | — | 7 |
| API access restrictions (read/decision test only) | 10 | 23 |
| Health and revision | 2 | 6 |
| **Total per IAM stage** | **68** | **148** |

136 preflight + 3 × 148 = 580 planned HTTPS checks for successful complete Gate 06. Preflight and emergency rollback do not create a Service probe. No OPA write attempts or backend operations in this Gate. Existing API management write restrictions are regression-tested offline and were exercised live in Gate 04.

OPA decision (200 JSON Boolean false) differs from API denial (401). Missing/malformed result, wrong revision, transport failure or non-200 decision response must deny dispatch in the later PEP.

## 11. Emergency recovery

If deployment or validation fails, keep traffic paused, inspect the exact current revision/UID and retained Gate 05 CM ownership/content against evidence, and have instructor authorize recovery. Select the exact **current** Gate 06 revision's manifest folder (baseline/revoked/restored). Never use a stale patch or re-enable a revoked grant by reverting to baseline.

```bash
(
  set -e
  STAGE='REPLACE_EXACT_CURRENT_STAGE' # baseline, revoked, or restored
  case "$STAGE" in baseline|revoked|restored) ;; *) exit 2;; esac
  D="build/gate06/manifests/$STAGE"
  kubectl --context "$CTX" -n policy-system patch deployment opa-runtime --type=json \
    --patch-file "$D/emergency-gate05-rollback.json" --dry-run=server -o name
  kubectl --context "$CTX" -n policy-system patch deployment opa-runtime --type=json \
    --patch-file "$D/emergency-gate05-rollback.json"
  kubectl --context "$CTX" -n policy-system rollout status deployment/opa-runtime --timeout=180s
)
python gates/gate06-iam-data/validate.py --phase rollback
```

Rollback verifies exact original Gate 05 release and 136 fixed HTTPS cases, including all ten Chopper combinations denying. A failed patch may mean another revision is already running; reconcile rather than force change. Rollback PASS is recovery evidence only. Recovery and rerun require instructor-coordinated cleanup/reconciliation of already-created Gate 06 objects and fresh render/evidence; do not delete reviewed active ConfigMaps or rewrite evidence. Prefer restoring forward with a newly reviewed monotonic data version in real systems.

## 12. Evidence and Definition of Done

Each stage writes evidence/gate06-.../run-metadata.json, gate-results.json, gate-report.md, junit.xml, sanitized-events.jsonl and sha256-manifest.txt. Run metadata binds stage, prior accepted run, IAM version/hash, exact policy revision, image/CLI pin, ConfigMap, deployment/SA/service and replica UIDs, proof count. No raw credentials or arbitrary response bodies are stored. Digest manifest detects accidental changes; it isn't signed audit evidence. Use appropriate evidence storage, access controls and retention.

- [ ] Accepted Gate 05 final, exact config/credential/namespace identities; review baseline assignment inventory and grant approvals.
- [ ] Actual Pydantic strict parser tests and real pinned OPA check/test in all stages; unsafe mutants rejected, no invalid data activated.
- [ ] Preflight PASS, controlled baseline v1 with 40/18/22, revoked v2 with 40/16/24, restored v3 with 40/18/22; same Rego bytes and distinct data/revisions.
- [ ] Both replicas and Service evidence in all stages; final evidence binds prerequisite stages. Preserve failure/rollback evidence if applicable.
- [ ] Remove temporary probes and temporary Secret only; verify cleanup; retain immutable releases and original decision credentials under approval.
- [ ] SpeechOPS 80/100 and instructor acceptance.
- [ ] Acknowledge this remains a decision service, not backend enforcement. Gate 07 introduces the Python PEP.

## 13. Interview value

A student can explain joiner/mover/leaver controls, least privilege, scope boundaries, separation of policy from entitlements, schema validation, deterministic revocation and change evidence. Real companies need repeatable access reviews and removals, not AI guessing what a user should be able to do.

## 14. Troubleshooting

| Symptom | Action |
|---|---|
| Pydantic rejects IAM document | Check exact data types, version, supported role/scope, keys and canonical identity slug. Do not loosen the validator. |
| OPA fails to compile/test | Check approved pinned CLI, scoped lookup and independent fixtures. Never change expectations simply to force PASS. |
| Guarded patch fails | Verify Deployment UID, current policy volume and revision. Reconcile exclusive change window; never force. |
| New replicas differ | Check rollout status, Ready Pod UID, exact content revision and EndpointSlice identity. |
| Chopper has access after revocation | Stop, isolate the intermediate lab, inspect evidence and consider approved rollback to Gate 05. |
| PEP or Kong still permits a route | Gate 06 tests PDP decisions only; future PEP and isolation controls are required. |
| Evidence rejects predecessor | Do not edit prior evidence; use correct passing phase/revision/config run. |

## 15. Jira stories

| Story | Deliverable |
|---|---|
| [KONG-43](https://theowaf.atlassian.net/browse/KONG-43) | Scoped IAM contract and Chopper |
| [KONG-44](https://theowaf.atlassian.net/browse/KONG-44) | Strict Pydantic IAM validation |
| [KONG-45](https://theowaf.atlassian.net/browse/KONG-45) | Rego data-backed authorization |
| [KONG-46](https://theowaf.atlassian.net/browse/KONG-46) | Guarded version transitions |
| [KONG-47](https://theowaf.atlassian.net/browse/KONG-47) | Live revocation/restoration proof |
| [KONG-48](https://theowaf.atlassian.net/browse/KONG-48) | Evidence, SpeechOPS and handoff |

References: [Pydantic strict mode](https://docs.pydantic.dev/latest/concepts/strict_mode/), [Pydantic ConfigDict](https://docs.pydantic.dev/latest/api/config/), [OPA policy testing](https://www.openpolicyagent.org/docs/policy-testing), [OPA CLI](https://www.openpolicyagent.org/docs/cli).
