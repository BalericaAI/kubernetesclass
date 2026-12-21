# Project 10 — Gate 12: Automated Security Assurance

Parent Epic: [KONG-67](https://theowaf.atlassian.net/browse/KONG-67). Active cloud GKE / Vertex AI / Gemini; EKS / Bedrock / Claude parity NOT_TESTED. Claude Code assists development and critical review. It never attests or authorizes deployment.

## 1. Why a company needs this

You have eleven gates of infrastructure, PKI, OAuth, authorization, network isolation, evidence and security intelligence. Now imagine the CISO asks, "Can you prove it works, not just show me a diagram?"

A running Pod is not proof of security. A YAML file is a statement of intent. Security assurance connects the statement of intent to **observed behavior**: the right person gets in, the wrong person is denied, a failure stops the operation safely, and the system recovers without a bypass.

This is the graduation gate. No new runtime security service or AI agent is needed. The validator runs as a separate, instructor-controlled program on the workstation. Existing gates are the system under test. The validator cannot create Kubernetes objects, rotate certificates, change IAM or OPA, or execute an MCP tool. It calls the existing Gate10 and Gate11 independent validators (which inspect actual live objects/logs; prior Gate10 probe Jobs must already be executed by the operator). It does not call Gemini again just to validate a result.

## 2. Architecture

```mermaid
flowchart TD
  A["Gates01–09: accepted live reports"] --> P["Gate12: independent evidence verification"]
  F["Gate10 fresh gateway test Jobs"] --> B["Gate10 independent live validator + replay"]
  B --> P
  G["Gate11 fresh Vertex analysis, human acknowledgement"] --> C["Gate11 independent live validator + replay"]
  C --> P
  M["Gate10 fixture cases + Gate11 mock faults + Gate12 unit tests"] --> P
  S["Read-only GKE operational snapshots before/after each capture"] --> P
  P --> D{"All mandatory checks passed?"}
  D -->|No| X["FAIL or INCONCLUSIVE — no approval"]
  D -->|Yes| R["JSON / SHA256 / Markdown / JUnit / HTML"]
  R --> H{"Instructor: SpeechOPS + residual risks"}
  H -->|Accept| Z["Bounded lab acceptance, cleanup, Jira"]
  H -->|Reject| X
```

This is a deterministic acceptance program, not a new LLM workflow. Reuse the Gate10/11 dependencies in their separate interpreters. Python standard library is sufficient for Gate12 itself.

## 3. Evidence plan

| Control | Scope | Actual evidence required |
|---|---|---|
| GKE, WIF, baseline RBAC and isolation | historical live (01); fresh Gate10/11 preflight and snapshot | Approved cluster/context, source reports, current policy specs |
| Falcon and Lindworm backends | historical live (02); fresh (10) | Both actor read calls; exactly four allowed receipts across initial/recovery phases |
| PKI, mTLS gateway and trusted upstream | historical live (03–05); fresh (10) | Actual TLS/SDK, fresh signed leaves, trace binding |
| OAuth, OPA, DGC | historical live (06–07); fresh (10) | Positive own-kingdom calls, two cross-kingdom denies per actor, missing/malformed bearer rejected |
| Key regeneration, revocation and PKI outage/restoration | historical live (08) | Nine distinct key fingerprints, three consecutive changes per identity, actual revocation/CRL/outage/recovery validator |
| CNI, gateway guards, IAM, effective RBAC, admission | historical live (09); fresh partial (10–11) | Full 320 TCP observations in Gate09; rate/size/timeout guards, server-side dry runs, RBAC; fresh 32 TCP observations in Gate10, fresh inference-only profile in Gate11 |
| Threat model and fixtures | mock (10) | 29 local cases, including bad certificate, OAuth, malformed policy response and PDP unavailable; 27 no backend dispatch |
| Agent workflow and provider fault handling | mock and fresh live (11) | Mock provider faults and checkpoint recovery; real five scoped Gemini analyses; acknowledged output; execution_authorized=false |
| Final integrity and drift | fresh inventory (12) | Code and report hashes, live job UIDs/times, identical gateway facts and agent analysis after replay, stable operational resource/Pod snapshot |
| AWS optional | NOT_TESTED | No EKS or real Bedrock claim |

Gate07 and Gate08 earlier live failure injection is verified through accepted historical evidence, not repeated destructively at Gate12. Gate10 fixture and Gate11 mock test failures are deliberately isolated from the cluster. Gate10 live negative/recovery cases are new in this session. No disruptive fault injection is performed by the capstone; if an instructor wants to reproduce the earlier real outage, use the original Gate07/08 procedure with its opt-in and restoration on a disposable isolated cluster before Gate09. Never interrupt shared/production workloads.

## 4. Prerequisites and ordering — read before deployment

- Original student Terraform infrastructure, private/isolated GKE, Vertex Gemini approved model, Gate01 configuration; all eleven gate packages extracted as siblings gate01 through gate11 beside gate12. No production/customer workloads or data.
- Canonical original reports `gateXX/evidence/live.json`, `live.json.sha256`, and `gateXX/config/gateXX.local.json`. Preserve exact bytes and filenames; all previous reports must be live PASS and linked, not mock. Retain public leaf/CA copies and directory from prior labs in protected storage. Do not copy credentials into Gate12.
- Python 3.12, Bash/WSL, kubectl, gcloud, existing appropriate reviewer access (including impersonation for prior preflights); separate Gate10 venv and Gate11 venv. Gate12 uses stdlib. Set active context to the intended GKE context; no automatic AWS fallback. Do not run with Python -O or PYTHONOPTIMIZE.
- Build and review Gate11 image **before** the acceptance window. Network connectivity, WIF, scoped IAM, certificates, quotas and provider access must be ready. Ensure reviewer and instructor are available; clocks synchronized. Gate10 infrastructure leaves last 30 minutes; refresh with the established Gate10 procedure (which creates new keys/leaf Secrets). Gate10 replay must finish while those leaves are valid; run sequentially.
- Plan Gate12 **before deploying the new Gate10 assessment Jobs**. The final capstone stages capture Gate10 while its Jobs/logs still exist, then Gate11 while its Jobs/logs and PVC still exist. Final snapshot checks may run after approved cleanup but must occur within the window. Gate10 and Gate11 reports in the canonical paths must be from the new session.
- If Gate10/11 have already been completed and cleaned up, old reports remain useful historical evidence but cannot satisfy this fresh acceptance. Preserve earlier assessment bytes in a protected separate archive. Use a new clean course deployment replay through Gate09 promotion and then Gate10/11; do NOT restore expired secrets, recreate old Jobs under old IDs, roll back the cluster unsafely, overwrite predecessor reports, or disable protections. This is deliberately demanding: end-to-end assurance must be planned, not added after destroying the evidence.
- Gate12 is a bounded two-hour window starting before the Gate10 probe Jobs and ending at instructor acceptance. The gateway live checks only prove the time when exercised. Short-life leaf expiry later is not a finding that the old evidence was invalid; it does mean the system needs the next approved refresh before further live MCP operations. Snapshot equality is configuration/runtime identity evidence, not proof of continuous TLS health or prevention of transient drift.

Directory structure:

```text
project10/
├── gate01 ... gate09/
├── gate10/
├── gate11/
└── gate12/
    ├── README.md
    ├── SPEECHOPS.md
    ├── CLAUDE.md
    ├── CLAUDE_CODE.md
    ├── JIRA_STORIES.md
    ├── LOCAL_VALIDATION.md
    ├── cleanup.md
    ├── scripts/validate_gate12.py
    ├── src/p10_assurance/
    ├── tests/test_assurance.py
    ├── config/README.md
    ├── examples/
    └── evidence/README.md
```

## 5. Offline validation — before the live window

From gate12 in Bash. Use the actual Python executable paths inside the earlier venvs. Gate11's CrewAI Pydantic constraint requires its own environment; do not combine the dependency sets. Follow Gate10 and Gate11 READMEs to install their exact pins.

```bash
export ROOT="$(cd .. && pwd)"
export G10PY="$ROOT/gate10/.venv/bin/python"
export G11PY="$ROOT/gate11/.venv/bin/python"
unset PYTHONOPTIMIZE
python -m unittest discover -s tests -v
python scripts/validate_gate12.py mock --gate10-python "$G10PY" \
  --gate11-python "$G11PY" --report evidence/mock.json
```

This runs the Gate12 suite, then calls the original Gate10 fixture and Gate11 mock validators using the correct interpreters. Actual frameworks are exercised; model APIs are not called. The mock JSON report and exact child evidence/sidecars under evidence/mock-artifacts/ must remain unchanged. An overall mock PASS never grants live acceptance. View mock.html locally, or read the Markdown/JSON.

## 6. Open the live assessment window

After Gate09 live PASS and Gate09 cleanup but before new Gate10 probes, establish a new session in Gate12. This verifies the original Gate01–09 chain, the actual GKE context and cluster identity. It creates only local files.

```bash
export SESSION="$PWD/evidence/session-$(date +%Y%m%dT%H%M%S)"
python scripts/validate_gate12.py begin --session "$SESSION" --student student01
```

The session stores the reviewed Python code, requirements and threat-register digest (not a full software attestation), historical live report/config hashes, cluster UID and opening time. Do not edit source during the run; if code changed, rerun mock and open a new session.

## 7. Fresh gateway regression

Perform the actual Gate10 README steps 5 and 6 as written. New run ID, forward refresh leaves, render/apply only reviewed objects, two Jobs, wait, generate Gate10 canonical evidence/live.json. Ensure Gate10 passes before proceeding. Do not run cleanup yet. With correct absolute paths for the **same** public inputs used in Gate10:

```bash
# In Gate12; set these to real earlier public inputs, not private-key filenames:
# PUBLIC = Gate03 public CA dir
# OLD_LEAVES = Gate08 public infrastructure leaf dir
# G9_LEAVES = Gate09 public infrastructure leaf dir
# FRESH = Gate10 newly refreshed infrastructure public cert dir
# IDENTITY = Gate06 protected identity directory (directory.json only)
python scripts/validate_gate12.py capture-gateway --session "$SESSION" \
  --python "$G10PY" --public "$PUBLIC" --leaves "$OLD_LEAVES" \
  --fresh-leaves "$G9_LEAVES" --new-leaves "$FRESH" \
  --directory "$IDENTITY/directory.json"
```

This verifies both Jobs' actual Kubernetes UIDs and successful timestamps inside the session, independently reruns Gate10 live validator with the original inputs, verifies its report/sidecar, compares actual correlation facts and case inventory (fresh fixture request IDs may differ). It hashes the current operational resource/Pod inventory before and after. No new probe creation, mutation or broad scan. Expect 12 gateway request IDs, 8 policy decision IDs, 4 backend receipts and 32 TCP observations with no denied dispatch. If validation takes too long to fit leaf lifetime, stop rather than bypassing expiry.

Once capture PASS, follow Gate10 cleanup/promotion (including removing probe Jobs, enrollment Secrets and old unmounted public ConfigMaps). Retain evidence. Only then prepare the Gate11 live run from this new Gate10 evidence. No other traffic in the bounded test window. If a later stage fails, preserve every failed report; do not repair by falsifying evidence or modifying a live session.

## 8. Fresh agent intelligence regression

Follow Gate11 README steps 6–8 with the already built reviewed image and approved StorageClass; new run ID, finite start Job, independent inventoried human acknowledgement Job, canonical Gate11 live.json report after both succeed. Do not clean up until capture passes. Gate11 itself must produce five valid Gemini assessments, source hash equal to this Gate10 report and no execution authorization.

```bash
python scripts/validate_gate12.py capture-intelligence --session "$SESSION" \
  --python "$G11PY" --image "$IMAGE" --storage-class "$STORAGE_CLASS"
```

The second stage runs the actual Gate11 live validator, checks unchanged original analysis through replay, and compares operational snapshot to the gateway capture. No new inference call during this revalidation. If using a successful reviewed Gate11 resume, add --assessment-job resume both to Gate11 live validator and Gate12 capture; all unsuccessful test Pods must be preserved as evidence then individually cleaned up per instructor before snapshot. The window still requires successful resume and acknowledgement Jobs after gateway capture. Runtime snapshots include seven ready deployments, live Pod UID/spec and imageID/restarts, policy and Service identities/specs, namespaces, quotas/limits and mounted ConfigMap hash. Unrelated temporary terminal Jobs and unmounted ConfigMaps are excluded; unexpected active or failed Pods block comparison. API inspection observes snapshots, not every change between them. Secret values are not inspected or retained by Gate12.

## 9. Final assessment

```bash
python scripts/validate_gate12.py final --session "$SESSION" \
  --mock-report evidence/mock.json --report "$SESSION/final.json"
```

This reads and verifies both independent replay reports, session and capture receipts, every prior config and report, mock results and their child hashes. Recheck current snapshot and cluster UID. It writes JSON + SHA256 and Markdown, JUnit XML and static HTML. Open final.html from your workstation; no dashboard server, external scripts or Datadog license needed.

| Result | Meaning | Action |
|---|---|---|
| PASS (0) | All mandatory checks succeeded within stated scope | Eligible for instructor review only |
| FAIL (2) | Contradiction, failed control, drift, stale or tampered evidence | Stop; investigate, correct, rerun in new approved session |
| INCONCLUSIVE (3) | Missing evidence, permissions/logs unavailable, timeout or incomplete check | Stop; restore ability to measure and rerun |

If FAIL and INCONCLUSIVE both exist, FAIL dominates. Both block acceptance. A missing source should not be interpreted as proof the control was insecure. Reports never equate historical or fixture passes with current runtime. A precondition or report write failure can exit without a new report: preserve console status and earlier artifacts, correct the issue and do not mark passed. Derived HTML/Markdown/JUnit are convenience views; verify authoritative JSON and its sidecar, not the GUI alone.

## 10. Human sign-off

Instructor examines the underlying evidence, sample trace correlation, scope, failure/restoration history and SpeechOPS. Target at least 80/100, no critical misconception. Review residual risks in final.md; record human acceptance on a protected instructor workstation with real distinct reviewer identity. The record binds the exact final report hash, not a cryptographic signature. Inherited IAM, HA, secret egress, malicious model testing, supply chain and cloud parity remain outside this bounded lab. Signoff requires live PASS, unchanged code/source/replay/mocks and current snapshot, and completion within the session window.

```bash
# Instructor only. Replace with the actual score and reviewer ID.
python scripts/validate_gate12.py signoff --session "$SESSION" \
  --report "$SESSION/final.json" --mock-report evidence/mock.json \
  --reviewer instructor01 --speechops-score 85 \
  --no-critical-misconceptions --accept-residuals
# Interactive confirmation: ACCEPT-BOUNDED-LAB
```

This does not authorize remediation or close Jira. Reviewers must use separately controlled identities and change-control records; a typed reviewer name is not proof of identity. Store acceptance evidence for one year for the lab (example company seven years only if their records policy requires it). Store hashes and retained data in restricted evidence storage; optionally use signed attestations/object retention in an enterprise. Protect source reports; hashes can be recomputed by a malicious writer. Never upload secrets or raw log streams to Jira/Claude Code.

## 11. Definition of Done

- [ ] Gate01 through 09 original historical live evidence chain reviewed, complete; no mock substitution.
- [ ] Fresh Gate10 positive/negative/recovery live test and independent capture PASS.
- [ ] Fresh Gate11 real Gemini inference/acknowledgement, independent capture PASS.
- [ ] Isolated failure tests and Gate12 unit tests PASS; prior live fault evidence clearly labeled.
- [ ] Final JSON/hash and source/capture/child report hashes reviewed; scope counts reconcile.
- [ ] No real AWS inference or GKE controls claimed beyond observed results; AWS NOT_TESTED.
- [ ] SpeechOPS demo, Claude Code review, independent instructor sign-off and cleanup.
- [ ] Jira stories transitioned manually only after their acceptance criteria and evidence are reviewed.

References: [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/), [kubectl auth can-i](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_auth/kubectl_auth_can-i/), [Kubernetes impersonation](https://kubernetes.io/docs/reference/access-authn-authz/user-impersonation/). See Gate01–11 primary documentation references for each control.
