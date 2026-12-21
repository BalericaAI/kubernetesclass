# Project 10 | Gate 01 — Environment Preparation

**Epic:** [KONG-56](https://theowaf.atlassian.net/browse/KONG-56).
**Foundation:** [KONG-55](https://theowaf.atlassian.net/browse/KONG-55).

## 1. Purpose

Before deploying an AI-facing MCP service, make sure you know which cloud,
cluster, identities, and networks you are using. A successful pod deployment
does not prove that the environment is secure. This Gate proves that a small
workload can access an approved model with a managed identity, and that
unauthorized pod-to-pod connections do not work.

Business value: prevent mistaken deployments, restrict credentials and network
access, and produce evidence that another engineer can reproduce. These are
transferable platform-engineering and DevSecOps skills.

**Not deployed yet:** MCP server, NGINX, OpenBao, OAuth, OPA, key rotation,
Falcon/Lindworm apps, agents, CrewAI, or LangGraph. These are later Gates.

## 2. Decisions carried forward

- Primary: existing GCP Terraform infrastructure, GKE, Vertex AI Gemini.
- Optional: EKS with Bedrock Claude, explicit activation only. Gate 01's active
  configuration and live tests intentionally accept GCP only. AWS detection is
  unit-tested; optional AWS config is a template, not a live overlay.
- Private lab, no public gateway or production data. Project 9 remains isolated.
- Separate NGINX inbound and upstream mTLS; OAuth and OPA remain deterministic.
- Gate 08 will implement OpenBao, ~5-minute new key-pair rotation and 7-minute
  leaf TTL; no runtime agent gains signing authority.
- Gate 11: Pydantic, bounded CrewAI specialist coordination, LangGraph
  investigation state and recovery, provider adapters, mock provider.
- Claude Code runs on student workstation, not the application cluster.

## 3. Prerequisites

An existing, authorized student GCP project (prefer distinct project per
student), approved Terraform state + VPC + subnets + GKE cluster, and a
ready Linux node. Workload Identity Federation for GKE must be enabled;
Standard clusters need a WIF-enabled node pool. Autopilot is accepted if
ready nodes are present and the preflight passes. NetworkPolicy enforcement
must already be configured (Dataplane V2 or GKE NetworkPolicy enabled).
Vertex AI API, access to an approved Gemini model/location, billing/quota
approval and Artifact Registry Docker repository must exist. This Gate does
not create or recreate your remote state, network, cluster, or registry.

**Networking:** the supplied probe policy deliberately permits only DNS,
GKE metadata endpoints, and one approved IPv4 Google API VIP /30 on TCP 443.
The existing VPC and DNS must already support Private Google Access with
private.googleapis.com or restricted.googleapis.com and resolve the chosen
regional/global Gemini API endpoint through that path. Verify DNS and route
configuration with the infrastructure owner. Private Google Access alone
does not automatically configure appropriate private DNS. If your enterprise
uses Private Service Connect, IPv6 or an explicit proxy, adapt the narrow
egress rules as a reviewed design; this template does not support them.
The VIP permits multiple Google services: IAM remains essential.

Workstation: Git, gcloud authenticated to the correct account, kubectl
with GKE auth plugin, Docker/buildx, Python 3.11+ and pip, Claude Code
with an approved account. Use Bash (Linux/macOS, WSL or Git Bash). The
cluster administrator/reviewer must have delegated rights to inspect nodes,
namespaces, deploy these namespaced lab objects and impersonate the probe
KSA for four negative RBAC checks. Do not assign this access to the probe
itself or grant cluster-admin just to pass the tests.

No service account key, API key, AWS static credentials, or root CA keys.
Use normal gcloud authentication for your workstation and WIF for the pod.
Cloud API charges and registry storage may apply.

## 4. Inspect the cluster before changing anything

From this directory:

```bash
cp config/gate01.example.json config/gate01.local.json
```

Edit the local config with real values. Do not commit it.
Choose the actual Gemini model available for your region; model names are
not guessed or auto-switched. Fill the actual image digest after step 5.
For node-local DNS, replace the DNS object with the following **only if
your network owner confirms this is the actual resolver address**:

```json
{"mode":"node-local-ip","cidr":"169.254.20.10/32"}
```

If you use kube-dns pods, confirm their labels with `kubectl -n kube-system
get pods --show-labels` after the context is approved. The supplied DNS
policy assumes the standard cluster.local suffix, and IPv4 service networking.

Set explicit deployment target (replace examples before running):

```bash
export PROJECT_ID="your-gcp-project"
export CLUSTER_LOCATION="us-central1-a"
export CLUSTER_NAME="your-gke-cluster"
export ARTIFACT_LOCATION="us-central1"
export ARTIFACT_REPOSITORY="your-approved-repository"
export CTX="gke_${PROJECT_ID}_${CLUSTER_LOCATION}_${CLUSTER_NAME}"

gcloud auth list
gcloud container clusters describe "$CLUSTER_NAME" \
  --location "$CLUSTER_LOCATION" --project "$PROJECT_ID"
# Confirm project, location, cluster, endpoint, and authorization before:
gcloud container clusters get-credentials "$CLUSTER_NAME" \
  --location "$CLUSTER_LOCATION" --project "$PROJECT_ID"
kubectl config current-context
kubectl --context "$CTX" get nodes -o custom-columns=NAME:.metadata.name,PROVIDER:.spec.providerID
kubectl --context "$CTX" get namespaces
```

Check the actual kubeconfig context output. The validator checks both the
expected context name and the control-plane endpoint against GKE, then examines
node provider IDs. If your organization uses a custom context alias, reconcile
it with the approved context before continuing; do not bypass the check.
The provider ID is secondary corroboration, not an authentication mechanism.
Stop if any p10 namespace already belongs to another project.

## 5. Build the small probe image

The probe makes a single synthetic Gemini smoke-test request. It also acts
as a tiny HTTP target/client to demonstrate actual network isolation.

Review the Dockerfile. Select an approved Python base image **by digest**
compatible with the cluster node architecture, and an exact approved
google-genai SDK version. The base and SDK are build-time inputs so this lab
does not silently trust mutable tags. Use your team's dependency lock/hashes,
artifact scanning and signed provenance if required; digest pinning alone does
not verify provenance. The supplied Dockerfile pins the direct dependency, not
the full transitive lock.

```bash
export PYTHON_BASE_IMAGE="python:3.12-slim@sha256:REPLACE_APPROVED_DIGEST"
export GOOGLE_GENAI_VERSION="REPLACE_APPROVED_SDK_VERSION"
export IMAGE_TAG="${ARTIFACT_LOCATION}-docker.pkg.dev/${PROJECT_ID}/${ARTIFACT_REPOSITORY}/p10-gate01-probe:gate01-v1"

gcloud auth configure-docker "${ARTIFACT_LOCATION}-docker.pkg.dev"
# Select your actual node architecture (example standard x86_64 nodes).
docker build --platform linux/amd64 \
  --build-arg PYTHON_BASE_IMAGE="$PYTHON_BASE_IMAGE" \
  --build-arg GOOGLE_GENAI_VERSION="$GOOGLE_GENAI_VERSION" \
  -t "$IMAGE_TAG" probe
docker push "$IMAGE_TAG"
```

Copy the pushed registry manifest digest from the registry/push receipt,
not the local Docker image ID. Set `probe_image` in the config to the full
repository/image@sha256:digest reference with no mutable tag. The GKE node
image-pull identity must have repository read permission; do not give that
identity model inference permissions. The model call uses the pod identity.

## 6. Configure dedicated GKE workload identity

Review `terraform/vertex-probe-iam.tf.example`. Incorporate the scoped role
and IAM member into your existing Terraform environment under its existing
state; do not initialize a new state for this snippet. The role contains
only the predictor permission for the synthetic Gemini smoke test. If your
organization has a suitable existing role, use the approved equivalent.
Have the infrastructure owner review a plan, then approve the IAM change.

The principal identifies the exact namespace and service account:
p10-observability/vertex-probe-sa. A Kubernetes SA principal can be equivalent
across clusters in the same GCP workload pool, so use a dedicated student
project or enforce an equivalent separation. Do not confuse namespace/
service account isolation with independent GCP projects.

## 7. Run the preflight validator

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python scripts/validate_gate01.py --config config/gate01.local.json \
  --phase preflight --report evidence/preflight.json --render-dir rendered
```

The script is read-only with respect to GCP and the cluster. It uses a typed
Pydantic contract, checks the cluster endpoint and WIF, verifies no foreign
namespace collisions, checks policy enforcement configuration, verifies the
enabled API, and checks the exact registry digest. It outputs a JSON report and
SHA-256 sidecar. It generates probe manifests only after preflight passes.
A local test passing is not a cloud acceptance result.

## 8. Deploy the nine namespaces

| Namespace | Purpose |
|---|---|
| p10-mcp-gateway | NGINX mTLS gateway |
| p10-mcp | MCP server + PEP |
| p10-pki | OpenBao issuing authorities |
| p10-identity | OAuth identity provider |
| p10-policy-system | OPA decision service |
| p10-falcon | Falcon simulation |
| p10-lindworm | Lindworm simulation |
| p10-observability | Agent intelligence and telemetry |
| p10-security-testing | Transient security test workloads |

Kustomize base includes namespaces, restricted Pod Security labels,
dedicated SAs with token automount disabled, ResourceQuotas, LimitRanges,
and default-deny ingress and egress. Quotas currently disallow LoadBalancer
and NodePort Services. Gate 04 must explicitly review and permit only the
approved private gateway Service; do not remove the quota wholesale. No
cross-namespace application traffic is permitted until later Gates.

```bash
kubectl --context "$CTX" kustomize kubernetes/overlays/gcp
kubectl --context "$CTX" apply -k kubernetes/overlays/gcp
python scripts/validate_gate01.py --config config/gate01.local.json \
  --phase baseline --report evidence/baseline.json
```

Review baseline output. It includes sampled denied Kubernetes RBAC
capabilities for vertex-probe-sa. Lack of impersonation authorization is
INCONCLUSIVE, not PASS; ask the authorized reviewer to run this test.

## 9. Prove actual NetworkPolicy enforcement

The renderer produces five manifest groups. Apply them **in order**.
Read each JSON file first. Labels scope the allow policies to short-lived
probe pods; other p10 pods remain isolated. Job names are fixed for
reproducibility; remove only the previous Gate 01 probe resources before a
fresh run. Don't reuse old job success from another attempt.

```bash
kubectl --context "$CTX" apply -f rendered/00-setup.json
kubectl --context "$CTX" -n p10-security-testing rollout status \
  deployment/p10-gate01-target --timeout=180s
kubectl --context "$CTX" apply -f rendered/01-positive.json
kubectl --context "$CTX" -n p10-security-testing wait --for=condition=complete \
  job/p10-gate01-positive --timeout=150s

kubectl --context "$CTX" apply -f rendered/02-negative.json
kubectl --context "$CTX" -n p10-security-testing wait --for=condition=complete \
  job/p10-gate01-egress-deny job/p10-gate01-ingress-deny --timeout=150s

kubectl --context "$CTX" apply -f rendered/03-final-positive.json
kubectl --context "$CTX" -n p10-security-testing wait --for=condition=complete \
  job/p10-gate01-positive-after --timeout=150s
```

The allowed client must reach the same internal target before and after the
negative tests. All network clients must resolve DNS. The egress-deny client
is intentionally accepted by the target ingress policy but lacks target
egress; the ingress-deny client is allowed target egress but rejected at
target ingress. A connection refusal/reset is not accepted as evidence of a
network-policy timeout. This controlled experiment supports the lab
conclusion but does not prove every possible packet path; Gate 09 expands
actual isolation testing. Different CNIs may reject rather than drop traffic;
document the behavior with the instructor rather than weakening validation.

## 10. Prove Vertex AI inference from a GKE pod

Review `rendered/04-vertex.json`. The only AI egress policy selects the
temporary Vertex probe pod. No cloud key is mounted. The SDK obtains ADC
through the GKE metadata server. The probe verifies metadata-based ADC and
makes one model call with a small token budget and synthetic prompt; it
does not log prompt/response content or credentials.

```bash
kubectl --context "$CTX" apply -f rendered/04-vertex.json
kubectl --context "$CTX" -n p10-observability wait --for=condition=complete \
  job/p10-gate01-vertex --timeout=150s

python scripts/validate_gate01.py --config config/gate01.local.json \
  --phase live --report evidence/live.json
```

Expected safe probe log (example, not a live result):

```json
{"probe":"vertex","status":"PASS","detail":"Non-empty Gemini response"}
```

If the live call fails, inspect authorized sanitized logs, verify regional
model availability, API and IAM, WIF node eligibility, DNS/private Google
API route and metadata allow rules. Do not add 0.0.0.0/0 egress, use a service
account key, grant Owner/Editor, or turn off NetworkPolicy. A 403 is different
from a DNS failure or blocked egress. Ask Claude Code for hypotheses, then
collect your own evidence.

## 11. Evidence and Definition of Done

- All required preflight, baseline and live checks report PASS.
- Both positive network calls and both independent negative tests succeed.
- Gemini responds from the dedicated WIF-enabled Kubernetes workload.
- All nine namespaces retain restricted PSS, default deny, resource controls,
  dedicated SAs and no external Services.
- Cloud detection corresponds to the explicit configured deployment.
- No static credentials or broad privileges were added.
- Student completes CLAUDE_CODE.md and SPEECHOPS.md; instructor reviews.
- Retain evidence JSON files and their SHA256 sidecars. Hashes detect byte
  changes but don't prove authenticity; use controlled storage/signoff.
- Update Jira stories with sanitized results only.
- Clean up the temporary resources according to cleanup.md. Re-run
  baseline phase after cleanup if desired. Preserve the nine namespaces.
- Gate 02 is blocked until successful live validation and human signoff.

PASS describes actual evidence from the specified phase; FAIL means a check
failed; INCONCLUSIVE means evidence is missing or unavailable. The script
exits nonzero for FAIL and INCONCLUSIVE. Running the supplied unit tests
alone does not constitute Gate 01 completion.

## 12. References

- [GKE Workload Identity](https://cloud.google.com/kubernetes-engine/docs/concepts/workload-identity)
- [GKE network-policy controls and metadata exceptions](https://cloud.google.com/kubernetes-engine/docs/how-to/network-policy)
- [Private Google Access configuration](https://cloud.google.com/vpc/docs/configure-private-google-access)
- [Kubernetes NetworkPolicies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Vertex AI access control](https://docs.cloud.google.com/gemini/platform/models/access-control)
- [Google Gen AI SDK examples](https://docs.cloud.google.com/vertex-ai/generative-ai/docs/samples/googlegenaisdk-textgen-chat-with-txt)
- [Claude Code permissions and CLI](https://code.claude.com/docs/en/cli-reference)
