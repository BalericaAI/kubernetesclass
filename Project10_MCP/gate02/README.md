# Project 10 — Gate 02: Private MCP Server Foundation

## 1. Why this Gate exists

An MCP server makes a set of capabilities discoverable and callable by an MCP
client. It is not a language model, an API gateway, an identity provider, or a
security product. Your client can list tools and invoke a tool using structured
arguments. The server validates the arguments and translates the approved tool
into a backend operation. The model does not get an unrestricted shell.

In this Gate we establish the working application before adding the security
perimeter. A deliberately small, private and synthetic environment makes it
possible to isolate transport, validation and network problems before adding
OAuth, NGINX, mTLS, policy decisions or agents.

## 2. Architecture

```text
p10-security-testing
  Authorized-for-test MCP SDK client
       | Streamable HTTP /mcp     (internal TCP 8080)
       v
p10-mcp
  MCP server -> Pydantic -> fixed-route dispatcher -> receipt validation
       |                           |
       | HTTP POST /operation      | HTTP POST /operation
       v                           v
p10-falcon                     p10-lindworm
  Falcon simulation              Lindworm simulation
  private ClusterIP              private ClusterIP
  separate in-memory data        separate in-memory data

  Denied test client --X--> MCP (ingress)
  Allowed MCP client --X--> either backend directly (egress/ingress)
  Audit: client trace ID -> MCP decision -> backend receipt
```

These are separate workloads, namespaces and service accounts. The terms
"kingdom" and "restart" refer to synthetic application state, NOT live
workloads. A write stores a short fictional note in memory; restart increments
a counter. No Kubernetes mutation, shell, external network call, cloud API,
credential, real business data or persistent database is involved.

**Trust boundary:** plain HTTP inside the lab is intentionally temporary.
NetworkPolicy is based on namespace/pod selectors, not cryptographically
authenticated workload identity. Anyone entitled to create or relabel a
matching Pod may bypass a label-based boundary. No application identity,
per-user authorization, TLS, OAuth, OPA, or internet access is implemented
here. Host/Origin checks mitigate certain browser/rebinding threats; they
are not authentication. Never publish this Gate to the internet or port-forward
it as a substitute for the secured gateway. Use a disposable, isolated cluster.

## 3. Prerequisites

- Project 10 Gate 01 live PASS, reviewed, with its evidence file and SHA-256
  sidecar. Clean up Gate 01 probe resources using its cleanup.md; keep its
  namespaces, service accounts and baseline policies.
- GKE Standard recommended, network policy enforcement enabled; same context,
  project, registry, Workload Identity foundation and DNS configuration as
  Gate 01. Admission mutations on Autopilot or different CNIs may require an
  explicitly reviewed variant; do not relax checks to force a PASS.
- Terraform-managed existing infrastructure, approved registry access to
  build/push, Python 3.12, kubectl, gcloud and Docker/buildx. These manifests
  assume the normal cluster.local DNS suffix and Linux amd64 nodes (adjust
  approved image architecture if necessary).
- An authorized reviewer can impersonate the Gate 01 probe SA for its RBAC
  checks. No new IAM roles, SA keys or Vertex calls in this Gate.
- Claude Code can assist with reading and reviewing the lab; see
  CLAUDE_CODE.md. It does not authenticate the MCP client.
- Extract gate01 and gate02 into adjacent directories. Commands below run
  from gate02 unless stated otherwise. Bash or WSL is recommended.

## 4. The five tools

| MCP tool | Type | Approved arguments | Effect |
|---|---|---|---|
| get_kingdom_status | Read | kingdom | Synthetic health/counters |
| list_kingdom_services | Read | kingdom | Synthetic api/worker inventory |
| read_kingdom_data | Read | kingdom, key | Read mission/cargo note |
| write_kingdom_data | Simulated write | kingdom, key, value | Set short note in that kingdom |
| request_kingdom_restart | Simulated change | kingdom, service | Increment restart-request counter |

Kingdom is strictly falcon or lindworm. Keys are mission/cargo. Services
are api/worker. Notes are short, constrained plain text. No user-supplied
URLs, paths, commands or arbitrary objects. Pydantic rejects unknown fields.
The client learns the schemas using tools/list; the server independently
validates tools/call before dispatch and validates the corresponding receipt.
A schema describes a contract; an actual enforced validation step protects it.
Tool annotations are hints, not authorization.

## 5. Code orientation

```text
gate02/
  src/p10_mcp/
    contracts.py       # typed Pydantic inputs/outputs
    dispatcher.py      # fixed destinations, fails closed, no automatic retry
    server.py          # actual MCP SDK server, Streamable HTTP
    backend.py         # independent synthetic application instances
    audit.py           # sanitized JSON trace records
    client.py          # actual SDK client and negative probes
    __main__.py        # explicit entrypoint modes
  scripts/
    gate02_common.py   # safe manifest generation + Gate01 guard
    render_gate02.py   # read-only preflight + local render
    validate_gate02.py # read-only live assurance
  tests/               # loopback integration and negative unit tests
  config/
  kubernetes/          # generated-manifest explanation
  evidence/
  requirements.lock
  Dockerfile
  README.md
  SPEECHOPS.md
  CLAUDE_CODE.md
  JIRA_STORIES.md
  cleanup.md
```

MCP SDK 1.30.0 is deliberately pinned, and the lab exercises protocol
2025-11-25 with stateless JSON Streamable HTTP (one request at a time, no
persistent session ID). This is an intentional compatibility target, not a
claim that every other protocol version is disabled or that the SDK has no
remaining vulnerabilities. Review SDK advisories and dependency provenance
before deployment. The exact version lock is not a hash-verified supply
chain. Use an instructor-approved base digest and scan/sign images in an
enterprise pipeline.

## 6. Local tests

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.lock
python -m pip check
PYTHONPATH=src python -m unittest discover -s tests -v
```

The integration test launches three real loopback HTTP listeners and an
actual MCP client. It does NOT prove GKE network isolation. Local tests
also exercise invalid tool calls, backend receipt mismatches and
non-retry/non-redirect behavior. Read LOCAL_VALIDATION.md.

## 7. Build one image for the three runtime modes and test Jobs

One image, separate Pods and explicit entrypoint arguments. Obtain an approved
Python 3.12 slim base image digest from your organization's registry/source.
Replace the three placeholders before running.

```bash
export PYTHON_BASE_IMAGE='python:3.12-slim@sha256:REPLACE_WITH_APPROVED_DIGEST'
export IMAGE_TAG='REGION-docker.pkg.dev/PROJECT/REPOSITORY/p10-mcp:gate02-v1'
docker build --platform linux/amd64 --build-arg PYTHON_BASE_IMAGE="$PYTHON_BASE_IMAGE" -t "$IMAGE_TAG" .
docker push "$IMAGE_TAG"
gcloud artifacts docker images describe "$IMAGE_TAG" --format=json
```

Use the resulting full immutable image reference ending in @sha256:...
from the approved Gate 01 repository, not the tag. Authenticate your local
registry client using the approved gcloud process, not a service-account key.
The runtime Pods mount no cloud or Kubernetes credentials. The build/node
image pull path is distinct from runtime Pod egress.

```bash
cp config/gate02.example.json config/gate02.local.json
python -c 'import secrets; print(secrets.token_hex(5))'
```

Edit gate02.local.json: set image to the fully qualified digest reference,
run_id to the newly generated 10-character hexadecimal string. Verify
cluster context using Gate 01's expected context string, export CTX, and
make sure current-context matches. Never use a production context.

## 8. Render and inspect

```bash
export CTX='gke_PROJECT_LOCATION_CLUSTER' # replace using Gate 01
kubectl config current-context
python scripts/render_gate02.py \
  --gate01-dir ../gate01 \
  --gate01-config ../gate01/config/gate01.local.json \
  --gate01-report ../gate01/evidence/live.json \
  --config config/gate02.local.json --output rendered
```

Rendering requires the previous live evidence and matching hash, the explicit
GKE environment, the original Gate 01 baseline, and the registry digest.
It makes no cluster changes. Inspect all six JSON manifest groups before
applying. Kubernetes accepts JSON manifests as well as YAML.

- 00: six minimal NetworkPolicies; Gate 01 default denies remain.
- 01: Falcon and Lindworm Deployments and ClusterIP Services.
- 02: MCP Deployment and ClusterIP Service.
- 03: one allowed test Job, with run-scoped network access.
- 04: one isolated denied test Job; allowed egress to MCP, but not accepted
  by MCP ingress.
- 05: allowed health Job after the negative test.

## 9. Deploy in sequence

Confirm all Kubernetes commands point to the approved cluster. Stop if any
apply, rollout or wait fails; inspect, fix, then conduct a fresh experiment
using cleanup.md. Do not continue to later stages with failed evidence.

```bash
kubectl --context "$CTX" apply -f rendered/00-policies.json
kubectl --context "$CTX" apply -f rendered/01-backends.json
kubectl --context "$CTX" -n p10-falcon rollout status deployment/falcon --timeout=180s
kubectl --context "$CTX" -n p10-lindworm rollout status deployment/lindworm --timeout=180s
kubectl --context "$CTX" apply -f rendered/02-mcp.json
kubectl --context "$CTX" -n p10-mcp rollout status deployment/mcp-server --timeout=180s

kubectl --context "$CTX" -n p10-mcp get svc,pods
kubectl --context "$CTX" -n p10-falcon get svc,pods
kubectl --context "$CTX" -n p10-lindworm get svc,pods
```

Observe ClusterIP, no external IPs, healthy workloads, restricted PSS.
The Kubelet's health checks do not establish client identity. Exactly one
replica per application is intentional: state is volatile and is not
replicated; HPA would produce inconsistent simulated counters.

## 10. Prove actual MCP and isolation

```bash
RUN_ID=$(python -c 'import json; print(json.load(open("config/gate02.local.json"))["run_id"])')
kubectl --context "$CTX" apply -f rendered/03-client.json
kubectl --context "$CTX" -n p10-security-testing wait --for=condition=complete \
  "job/p10-gate02-exercise-$RUN_ID" --timeout=210s
kubectl --context "$CTX" -n p10-security-testing logs "job/p10-gate02-exercise-$RUN_ID"

kubectl --context "$CTX" apply -f rendered/04-denied.json
kubectl --context "$CTX" -n p10-security-testing wait --for=condition=complete \
  "job/p10-gate02-denied-$RUN_ID" --timeout=210s
kubectl --context "$CTX" apply -f rendered/05-after.json
kubectl --context "$CTX" -n p10-security-testing wait --for=condition=complete \
  "job/p10-gate02-after-$RUN_ID" --timeout=210s
```

The SDK negotiates initialization, discovers exactly five tools and proves
strict input schemas, independent data, synthetic read/write/restart, then
five deliberate invalid invocations (unknown tool, invalid kingdom, extra
URL field, overlong note, invalid service). It checks Host, Origin, malformed
JSON, request size, unsupported protocol header, direct-backend denials
and successful MCP access. It restores the original note; counters remain
synthetic and accumulate until the Pod restarts.

Negative network probes require DNS success and a TCP timeout. A reset or
connection refusal is ambiguous and cannot pass; a CNI that rejects instead
of dropping needs instructor-approved equivalent evidence. Negative tests
are bounded to these tested paths; NetworkPolicy is additive and not a
general proof of isolation against a cluster administrator.

## 11. Independent live validation

```bash
python scripts/validate_gate02.py \
  --gate01-dir ../gate01 \
  --gate01-config ../gate01/config/gate01.local.json \
  --gate01-report ../gate01/evidence/live.json \
  --config config/gate02.local.json --report evidence/live.json
```

This validator is read-only. It checks the nine namespace baselines and
exact policy inventory, actual deployment and Pod settings, private
Services, real completed Job evidence, and the order of tests. It looks
for 19 unique request IDs: 14 successful calls with a matching backend
receipt and 5 rejected calls with no dispatch or receipt. The validator
fails closed on missing/ambiguous evidence. Logs are bounded and safe
metadata only; truncated/rotated logs can require a rerun.

Example audit sequence (illustrative, not live output):
- client trace: request_id = UUID, operation = get_kingdom_status
- MCP: tool_dispatch / attempt
- Falcon: backend_operation / success / simulated
- MCP: tool_decision / success / validated_receipt

A rejected request should have only tool_decision / rejected. A request ID
is an evidence correlation key, not an authorization token. A backend
error might occur after a simulated operation committed, so no auto-retry.
Hashes detect changed evidence bytes; they are not signatures or proof of
origin. Store evidence in controlled storage and obtain human review.

## 12. Definition of Done

- Gate01 evidence is intact and current GKE baseline verified.
- Three restricted ready application Pods; private services, precise policies.
- 25 SDK/HTTP/network checks PASS in the live exercise; denied client and
  subsequent health Job complete. Independent validator PASS.
- 19 correlated receipts/decisions; no real infrastructure changes.
- Student explains all SpeechOPS items and reviews Claude Code findings.
- Sanitized evidence and SHA-256 sidecar retained; update KONG Jira stories.
- Remove temporary test Jobs and client-facing policies as described in
  cleanup.md before proceeding. Keep the three private workloads.
- No secrets, auth claims, public exposure, or production data.
- Live acceptance is the student's responsibility. Local tests and
  generated manifests are not a GKE deployment.

## 13. Next Gate

Gate 03 adds the next trust-control layer on the working MCP foundation.
Keep GCP/GKE as the active platform, Vertex/Gemini as the selected model
provider, and Bedrock/Claude as the optional AWS path in later Gates.
LangGraph and specialist agents will process evidence in later Gates;
they do not replace deterministic request authorization. Do not attach
an external AI client to this unprotected private foundation.

References: [Official Python SDK](https://github.com/modelcontextprotocol/python-sdk),
[MCP 2025-11-25 protocol](https://modelcontextprotocol.io/specification/2025-11-25),
[Kubernetes network policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/),
[Restricted Pod Security](https://kubernetes.io/docs/concepts/security/pod-security-standards/).
