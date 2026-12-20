# Project 9 — Gate 05: Rego Policy Engineering

**Two Kingdoms, One Law** · Epic [KONG-6](https://theowaf.atlassian.net/browse/KONG-6)  
**Prerequisite:** instructor-accepted Gate 04 final, including the replica replacement exercise.  
**Estimated time:** 2–3 hours, excluding prerequisite repair or image approval.  
**Outcome:** deterministic authorization decisions, independently tested and released to both OPA replicas.

## 1. Why this matters

Gate 03 taught us who is knocking on the door. Gate 04 gave us a judge who initially said no to everyone. Gate 05 teaches the judge the law.

Authentication asks **who are you?** Authorization asks **what are you allowed to do, to which resource?** A valid identity does not imply that it may restart, modify or delete anything. In a bank, for example, a reporting auditor may inspect transactions without being allowed to move money. Least privilege is a business requirement, not just a Kubernetes setting.

Rego is OPA's declarative policy language. Students describe the conditions under which an operation is permitted; OPA evaluates a structured request and returns a decision. No language model is involved in deciding. The same valid input and immutable policy/data produce the same Boolean decision. This is a practical foundation of our Deterministic Governance Core (DGC).

**Not yet an enforcement system.** OPA is a Policy Decision Point (PDP). An eventual Policy Enforcement Point (PEP) must create trusted input from the authenticated request and prevent backend dispatch unless OPA returns explicit true. The Gate 03 direct backend routes are still outside that operation-level enforcement path. Do not expose this intermediate lab to untrusted users. Gatekeeper remains our Kubernetes admission policy system, distinct from runtime OPA.

## 2. Architecture

```mermaid
flowchart LR
    T[Approved synthetic test client] -->|HTTPS + service credential| S[Private OPA ClusterIP]
    S --> A[OPA replica A]
    S --> B[OPA replica B]
    C[Immutable Gate 05 ConfigMap] --> A
    C --> B
    O[Retained Gate 04 deny-all ConfigMap] -. approved rollback .-> A
    O -. approved rollback .-> B
    A --> D[Boolean decision]
    B --> D
    K[Kong authenticates requests] -. later PEP integration .-> S
```

Namespace: policy-system. Existing deployment: opa-runtime. Service: opa-runtime-service:8181. The existing TLS trust, service-account configuration, image digest and decision-client token are retained. The Gate 05 source is separate so Gate 04's release remains verifiable. Never load the entire policies/rego tree recursively: both stages declare the same package.

## 3. The laws of the two kingdoms

| Identity | Falcon | Lindworm |
|---|---|---|
| chewbacca | Operator | None |
| darth-malgus | None | Operator |
| hk-47 | Auditor | Auditor |

| Permission | Operator | Auditor | None |
|---|---|---|---|
| read (GET) | Allow | Allow | Deny |
| status (GET) | Allow | Allow | Deny |
| write (POST) | Allow | Deny | Deny |
| restart (POST) | Allow | Deny | Deny |
| delete (DELETE) | Deny | Deny | Deny |

Exactly 30 baseline cases = 3 identities × 2 resources × 5 operations; 12 allow, 18 deny. The expected matrix is checked in as an independent fixture. A role for Falcon is never a role for Lindworm. No user has delete. No wildcard, global admin, implicit role inheritance or user-provided role field.

Example synthetic decision input (not an authenticated human claim):

```json
{"input":{"schema_version":"1","trace_id":"12345678-1234-4234-8234-123456789abc","principal":"chewbacca","resource":"falcon","operation":"restart","method":"POST"}}
```

OPA should return {"result":true}. Change only resource to lindworm and it should return {"result":false}. POST to OPA evaluates a decision; it does **not** restart Falcon. The method inside input describes the hypothetical backend operation.

The request has exactly six fields. Version, principal, resource, operation and method have exact allowed values; a canonical lowercase UUID-shaped trace ID provides correlation, not proof of identity. Unknown fields, identity, scope, method mismatch, malformed types or unsupported operations deny. An OPA API bearer authenticates the service client, not the principal inside JSON. Future PEP must derive principal from verified Kong context, map operation/resource from its route registry, and prevent header/body spoofing.

## 4. Files

```text
gates/gate05-rego/
  README.md
  SPEECHOPS.md
  cleanup.md
  gate05_common.py
  render.py
  validate.py
policies/rego/gate05/authz.rego
policies/release/release_gate05.py
requirements/gate05-config.example.yaml
tests/policy/gate05_authz_test.rego
tests/policy/gate05_matrix.json
tests/integration/gate05_policy_probe.py
tests/unit/test_gate05_rego.py
```

Extract the ZIP into the project root after Gates 01–04. No prior file is overwritten.

## 5. Prerequisites and preparation

- Preserve accepted evidence, original Gate 04 configuration, TLS/CA, immutable release directory, original ConfigMap and private decision-client.token. Do not rerun Gate 04 credential generation.
- Approved digest-pinned OPA v1 image and exact matching local OPA CLI, Python 3.12, kubectl and gcloud installed. Review image and CLI supply-chain provenance as before.
- Independent review of matrix (not from the policy itself), authorized disposable GKE environment, RBAC to read and patch the exact Deployment, create one ConfigMap, create/remove temporary probe Pod, SA and Secret; permission to read logs and port-forward to specific OPA Pods.
- Stop traffic/other student changes during cutover; Recreate can temporarily make PDP unavailable. No production traffic. Instructor controls change and rollback window. A future PEP must fail closed throughout downtime.
- Confirm active context, cloud project, approved lab ID and credentials. Never use unreviewed versions or a live production environment.

```bash
cd Project9_OPA_Runtime
kubectl config current-context
gcloud config get-value project
opa version
CTX='REPLACE_APPROVED_CONTEXT'
LAB_ID='REPLACE_APPROVED_LAB_ID'
umask 077
cp requirements/gate05-config.example.yaml build/gate05-config.local.yaml
python3 -m unittest discover -s tests/unit -p 'test_gate05_*.py'
```

Edit build/gate05-config.local.yaml with the exact **accepted final** Gate 04 evidence run ID, real instructor approval reference and policy/change review reference. The earlier Gate 04 file remains build/gate04-config.local.yaml; --config is the earlier config and --gate05-config is new. Never commit local build/evidence or credentials.

## 6. Read the policy before running it

Open policies/rego/gate05/authz.rego. Explain each section:
- package and default false: missing proof of permission always denies.
- grants: identity mapped to a role in a specific resource only.
- permissions: a role's permitted operations.
- methods: prevents a read claim for a POST write.
- valid_input: rejects unrecognized input shape/values.
- allow: all conditions must be satisfied in the same decision.

Try tracing one valid Falcon read, one Lindworm write by Chewbacca, one HK-47 status, and one HK-47 write. Predict results **before** running any test.

## 7. Build and test the release

```bash
python3 policies/release/release_gate05.py
```

Builder loads and verifies accepted Gate 04 evidence and exact original release, constructs the successor, retains byte-identical Gate 04 API authorization policy and credential verifier, then invokes real pinned OPA:
1. Strict compilation (opa check --strict).
2. Independent 30-case authorization matrix and 16 malformed input cases.
3. Original Gate 04 API authorization tests, not the obsolete all-deny business test.
4. Mutation test — temporarily change default false to true.
5. Mutation test — temporarily give Chewbacca Lindworm operator.
Each mutant must compile and fail the tests; a compile error alone does not count. Only the correct source is published. Mutants are confined to temporary local directories and never delivered to Kubernetes.

Output build/gate05/release: authz.rego, api_authz.rego, data.json, release-metadata.json. The revision is SHA-256 over canonical source/data before the revision field itself is appended. This is content integrity, not a digital signature. The approval ref and test hashes are captured in metadata. No raw token, no test modules or expected matrix in the deployed ConfigMap. The real OPA CLI is mandatory; mocked Python unit tests do not satisfy the release gate.

## 8. Preflight and render

```bash
python3 gates/gate05-rego/validate.py --phase preflight
python3 gates/gate05-rego/render.py
```

Preflight tests the **old** deny-all runtime on both replicas, confirms accepted Deployment/Service/SA/ConfigMap UIDs and namespace UIDs, same exact revision, exact current replicas and endpoints, new names unused, and checks normal Service/Ingress exposure. It runs real Rego tests again. Expect 70 old-revision HTTPS cases: 30 denied decision requests, 2 health/revision, 3 API denials per replica. Store the preflight evidence and review separately before operating.

Renderer creates build/gate05/manifests:
- opa-config.yaml (new immutable content-addressed ConfigMap).
- deployment-cutover.json (JSON Patch tests the accepted Deployment UID, volume name, prior ConfigMap name and prior template revision, then updates only policy source and revision).
- deployment-rollback.json (inverse guarded patch).
- gate05-probe-sa.yaml, gate05-probe.yaml, plan.json (fresh probe identity and expected version).

No cluster mutations in either script. Do not use kubectl apply on either patch file. Rendered files are JSON, valid YAML syntax where named yaml. Review contents securely; policy ConfigMap contains a token verifier, not a token. No review via indiscriminate Git commits or screenshots. Guarded patch checks the relevant fields atomically, not every possible concurrent change; maintain an exclusive change window.

## 9. Controlled cutover

**Instructor approval required; no live production traffic.** Recheck context, approved preflight and exact names. The rollback source must still be present. Ensure permission for create configmaps, patch deployment and all probe resources. Do not relax Gatekeeper.

```bash
(
  set -e
  D=build/gate05/manifests
  kubectl --context "$CTX" create --dry-run=server -f "$D/opa-config.yaml"
  kubectl --context "$CTX" create -f "$D/opa-config.yaml"
  kubectl --context "$CTX" -n policy-system patch deployment opa-runtime --type=json \
    --patch-file "$D/deployment-cutover.json" --dry-run=server -o name
  kubectl --context "$CTX" -n policy-system patch deployment opa-runtime --type=json \
    --patch-file "$D/deployment-cutover.json"
  kubectl --context "$CTX" -n policy-system rollout status deployment/opa-runtime --timeout=180s
)
```

Stop on any failure. Do not blindly rerun after creation or failed patch. Review state against the approved plan. Recreate stops old replicas before the new revision is made Ready; this is deliberate and not zero-downtime. Keep original ConfigMap for rollback. Never patch individual Pods or use OPA's policy/data write API.

## 10. Service probe and final validation

Create the named temporary credential Secret (existing local Gate 04 token, no raw value on command line). Check name absent and authorize access first.

```bash
(
  set -e
  D=build/gate05/manifests
  kubectl --context "$CTX" -n security-testing create secret generic gate05-opa-probe-token \
    --from-file=token=build/gate04/decision-client.token
  kubectl --context "$CTX" -n security-testing label secret gate05-opa-probe-token \
    app.kubernetes.io/part-of=project9-opa-runtime daneel.lab/id="$LAB_ID"
  for f in gate05-probe-sa.yaml gate05-probe.yaml; do
    kubectl --context "$CTX" create --dry-run=server -f "$D/$f"
    kubectl --context "$CTX" create -f "$D/$f"
  done
)
kubectl --context "$CTX" -n security-testing get pod gate05-opa-service-probe -w
```

When Succeeded, Ctrl-C, then:

```bash
python3 gates/gate05-rego/validate.py --phase final
```

Expected 125 live HTTPS cases:

| Case group | One replica | Both replicas + Service |
|---|---:|---:|
| Baseline authorization matrix | 30 | 60 |
| Malformed requests | 16 | 32 |
| Additional Service decision cases | — | 4 |
| API access restrictions (no API write attempts in Gate 05) | 10 | 23 |
| Health and revision | 2 | 6 |
| **Total** | **58** | **125** |

25 allow, 71 deny, 23 rejected API calls, 3 health, 3 exact revision. Normal policy decisions are HTTP 200 with exact Boolean result. API authentication or access rejection is HTTP 401 for this approved runtime. Any missing, malformed or non-Boolean decision is a failure. Later PEP must map explicit false to 403, indeterminate to 503 without backend dispatch. Do not interpret 401 from the OPA service as a user authorization decision.

The validator checks approved context/project/cluster, both replica UIDs, full ConfigMap data, unchanged persistent resources, retained old ConfigMap, exact EndpointSlice ready targets, TLS using approved CA and SNI, and fresh external-to-workload probe identity. Direct local-only port-forward to each named Pod avoids mistaking load balancer sampling for proof. It verifies the runtime/endpoint set has not changed after testing. The probe uses fixed synthetic requests and only sanitized outcomes. No business mutations or OPA management writes in this Gate; API write restrictions remain regression-tested offline and tested live in Gate 04.

## 11. If cutover fails: rollback

Keep traffic paused. Record actual error/UID/revision; investigate with instructor. Only if the same Deployment now points to the exact successor and old ConfigMap's UID/content are confirmed, apply the reviewed reverse patch:

```bash
(
  set -e
  D=build/gate05/manifests
  kubectl --context "$CTX" -n policy-system patch deployment opa-runtime --type=json \
    --patch-file "$D/deployment-rollback.json" --dry-run=server -o name
  kubectl --context "$CTX" -n policy-system patch deployment opa-runtime --type=json \
    --patch-file "$D/deployment-rollback.json"
  kubectl --context "$CTX" -n policy-system rollout status deployment/opa-runtime --timeout=180s
)
python3 gates/gate05-rego/validate.py --phase rollback
```

Expected old release and all 70 read-only HTTPS cases. Rollback PASS is recovery evidence, **not Gate 05 completion**. If the patch test fails, do not force it or manually set a tag; reconcile reviewed state and evidence. Maintain deny/no external access until resolved. For retry preserve prior evidence, clean only owned temporary objects after review, rebuild/render to fresh paths with appropriate approved input, then repeat preflight and change approval.

## 12. Evidence and Definition of Done

Each phase writes evidence/gate05-.../run-metadata.json, gate-results.json, gate-report.md, junit.xml, sanitized-events.jsonl and sha256-manifest.txt. Retain successful preflight and final runs, failure/rollback if applicable, approval and final cleanup record. Exit 0 automated PASS, 1 FAIL, 2 INCONCLUSIVE; separate instructor signoff.

- [ ] Accepted Gate 04 and scoped grant matrix; verified local pinned OPA compilation and regression/mutation tests.
- [ ] Approved preflight PASS, old deny-all release and guarded cutover/rollback reviewed.
- [ ] Successor released, exact old release retained, same runtime/Service/SA identity.
- [ ] Fresh Service probe and both independent replica checks; 125 cases final PASS, expected results and exact revision.
- [ ] Clean temporary probe Pod, SA and credential Secret; preserve current and previous release and evidence.
- [ ] SpeechOPS score ≥ 80/100 and instructor acceptance.
- [ ] Explain what is still missing: enforcement, stronger network/RBAC isolation evidence, data-driven IAM, agentic integrations.

## 13. Troubleshooting

| Problem | Investigate |
|---|---|
| Rego check/test fails | Approved exact OPA v1, file paths, schema, grants, expected independent test fixture. Never change the expected oracle just to get PASS. |
| Mutation fails to fail | Test coverage inadequate; stop and review independent expectations. |
| New ConfigMap already exists | Verify ownership and source; never adopt unknown data or overwrite immutable release. |
| JSON Patch fails | Deployment UID, volume index/name, old CM and annotation; no forced replacement. |
| Replica mismatch | Pod generation, immutable mount, source hash, EndpointSlice identity; no signoff based on service sampling. |
| TLS/token error | Check trust chain, SAN, approved CA hash, mounted token binding, prior API rules. No insecure bypass. |
| OPA allows cross-kingdom | Stop; restore approved deny-all release if appropriate, diagnose and retest. |
| Backend still reachable via Kong | Expected in isolated intermediate Gate. OPA decides only, PEP integration comes later. |

## 14. Career discussion and handoff

Security engineers must demonstrate enforceable least privilege, regression checks, reviewable changes and rollback. This design is useful for regulated environments: it separates policy logic from infrastructure, lets application teams apply consistent authorization, and produces traceable evidence. It is not an attestation of compliance. Gate 06 separates role bindings from Rego into validated IAM data and introduces Chopper. No AI agent decides privileges.

## 15. Jira stories

| Story | Deliverable |
|---|---|
| [KONG-37](https://theowaf.atlassian.net/browse/KONG-37) | Approve authorization contract and matrix |
| [KONG-38](https://theowaf.atlassian.net/browse/KONG-38) | Implement strict default-deny Rego |
| [KONG-39](https://theowaf.atlassian.net/browse/KONG-39) | Prove regressions and unsafe mutations |
| [KONG-40](https://theowaf.atlassian.net/browse/KONG-40) | Publish successor and guarded rollback |
| [KONG-41](https://theowaf.atlassian.net/browse/KONG-41) | Validate replicas and Service |
| [KONG-42](https://theowaf.atlassian.net/browse/KONG-42) | Evidence, SpeechOPS, handoff |

References: [OPA policy language](https://www.openpolicyagent.org/docs/policy-language), [default keyword](https://www.openpolicyagent.org/docs/policy-reference/keywords/default), [every keyword](https://www.openpolicyagent.org/docs/policy-reference/keywords/every), [CLI reference](https://www.openpolicyagent.org/docs/cli).
