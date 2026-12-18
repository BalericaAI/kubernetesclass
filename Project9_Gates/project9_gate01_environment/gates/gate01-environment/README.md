# Gate 01 — Environment Preparation
## Two Kingdoms, One Law · KONG-2

**Daneel Center of Cloud, AI & DevOps — Kubernetes Security Engineering**

[Project README](../../README.md) · [Architecture](../../architecture.md) · [Directory specification](../../directory.md) · [Threat model](../../threat-model.md) · [Jira KONG-2](https://theowaf.atlassian.net/browse/KONG-2)

## 1. Mission

Before building any security system, establish that you are operating in the right environment. An engineer who deploys to the wrong cluster is not demonstrating competence simply because the command succeeds.

In this Gate, you will verify an existing GKE environment, discover the existing Kong and Gatekeeper services from Project 8, confirm NetworkPolicy capability, create the approved project namespaces, test cluster DNS from a workload, and collect evidence.

You are **not** deploying Falcon, Lindworm, OPA runtime, PEP, or new Kong routes yet. You are not changing Terraform-managed networking or reinstalling Project 8.

### Business value

A reproducible preflight reduces change-induced outages, accidental cross-environment deployment, policy incompatibilities and time spent debugging later Gates. It also records what environment was evaluated rather than relying on a screenshot of a successful kubectl command.

### Expected outcome

- Correct cloud project, cluster context, API endpoint and cluster identity.
- Approved Kubernetes versions and sufficient Ready/schedulable nodes.
- Existing Kong proxy and Gatekeeper controller/webhook ready.
- GKE configured for NetworkPolicy enforcement; **actual data-plane isolation is deferred to Gate 10**.
- Six owned, labeled, Active namespaces.
- An actual fresh in-cluster DNS lookup resolving the Kubernetes API Service.
- Reviewed RBAC, exposure, version and foundation prerequisites.
- Machine-readable evidence, cleanup of the temporary DNS probe and completed SpeechOPS.

## 2. Required inputs and safety

Read and review all four foundation documents first. The instructor must approve the threat model, safe lab scope and version pins under KONG-1. Do not assume the entire foundation is approved because these documents exist.

You need:

- Existing Terraform-managed GCP networking and a functioning, authorized GKE student cluster.
- Existing Kong and Gatekeeper from Project 8 (not hosted outside your lab unless explicitly approved).
- Working kubectl and gcloud, Python 3.10+, Git, an approved registry, and permission to inspect the required resources.
- Instructor-approved non-secret lab identifier, GCP project, GKE cluster name/location/ID, Kubernetes context, HTTPS API endpoint, kube-system namespace UID, exact kubectl/client and server versions, minimum node capacity and component names.
- An instructor-reviewed digest-pinned BusyBox-compatible probe image that supports `nslookup` as a non-root user. Do not substitute a floating tag or assume a digest from another student's image.
- Approved private/restricted client ingress and verified HTTPS configuration. No public insecure authentication-only topology.
- Separate restricted user/service-account review evidence for Kubernetes RBAC. No real production data or credentials.

The validator uses **only the Python standard library**. No pip installation or AI API required. It queries Kubernetes and GKE without changing persistent objects; `auth can-i` submits a non-persistent access review. The renderer makes local files only. Namespace creation, probe creation and cleanup are explicit student/instructor operations.

In a restricted lab an instructor may create namespaces and the probe if the student lacks permission. Do not grant cluster-admin just to make the lab pass.

## 3. Package and working directory

Extract the supplied Gate 01 package **into the existing Project9_OPA_Runtime project root**, preserving the paths. Review changes before merging into Git; do not overwrite an existing custom .gitignore without reviewing it.

```text
Project9_OPA_Runtime/
├── .gitignore                         # proposed baseline; merge if needed
├── requirements/
│   └── lab-config.example.yaml
├── gates/gate01-environment/
│   ├── README.md
│   ├── validate.py
│   ├── render.py
│   ├── SPEECHOPS.md
│   └── cleanup.md
├── manifests/
│   ├── namespaces/                    # six templates
│   └── testing/gate01-dns-probe.yaml   # temporary probe template
└── tests/unit/test_gate01_validator.py
```

The four foundation Markdown files are already separate deliverables. All commands below assume the project root unless indicated. Examples use Bash (Linux, macOS, WSL or Git Bash); use the equivalent Python executable on Windows if necessary.

```bash
cd Project9_OPA_Runtime
pwd
git status --short
python3 --version
kubectl version --client -o json
gcloud --version
```

## 4. Step 1 — Verify your assigned environment without deploying anything

Obtain the approved values from the instructor or an independently verified inventory of your assigned Terraform/GKE environment. Do **not** type whatever the current shell happens to report into the expected fields just to make the checker pass.

Read the local context and cloud project:

```bash
kubectl config current-context
gcloud config get-value project
```

Compare them to your approved values. If either is wrong, stop and correct your environment through the approved login/context procedure. Never change a cluster or project merely to silence the checker.

Once the expected context has been independently verified, set shell variables to the approved values (replace the placeholders; do not execute them literally):

```bash
CTX='REPLACE_APPROVED_CONTEXT'
GCP_PROJECT='REPLACE_GCP_PROJECT'
GKE_CLUSTER='REPLACE_CLUSTER_NAME'
GKE_LOCATION='REPLACE_REGION_OR_ZONE'
```

Review the non-secret identity fields:

```bash
kubectl --context "$CTX" config view --minify -o jsonpath='{.clusters[0].cluster.server}'
echo
kubectl --context "$CTX" config view --minify -o jsonpath='{.clusters[0].cluster.insecure-skip-tls-verify}'
echo
kubectl --context "$CTX" get namespace kube-system -o jsonpath='{.metadata.uid}'
echo
gcloud container clusters describe "$GKE_CLUSTER" \
  --project "$GCP_PROJECT" --location "$GKE_LOCATION" \
  --format='value(id,name,location,status)'
kubectl --context "$CTX" version -o json
```

Record approved context, endpoint, cluster ID and namespace UID together. The instructor must verify these identifiers describe the same GKE cluster, including private/DNS endpoints when relevant. A context name is an alias; the endpoint and kube-system UID provide extra checks against wrong-cluster selection. Do not use `--insecure-skip-tls-verify`. Do not dump raw kubeconfig, certificates, tokens or Secret contents.

### Step 2 — Discover the existing platform

Only after confirming that you have the correct cluster:

```bash
kubectl --context "$CTX" get nodes
kubectl --context "$CTX" get namespaces
kubectl --context "$CTX" get deployments -A
kubectl --context "$CTX" get services -A
kubectl --context "$CTX" get validatingwebhookconfigurations
gcloud container clusters describe "$GKE_CLUSTER" \
  --project "$GCP_PROJECT" --location "$GKE_LOCATION" \
  --format='json(networkConfig.datapathProvider,networkPolicy,addonsConfig.networkPolicyConfig,networkConfig.dnsConfig)'
```

Discover the actual Kong namespace, proxy Deployment(s), proxy Service name/type/HTTPS port; include KIC Deployment in the approved list if separate and required. Discover the Gatekeeper controller Deployment(s), webhook Service and validating webhook configuration. Do not assume the names from an example are correct or install a second copy.

GKE Dataplane V2 (`ADVANCED_DATAPATH`) has built-in NetworkPolicy support. Legacy GKE configurations must explicitly support and enable NetworkPolicy. The checker checks configuration; no packet-level enforcement is inferred. If your configuration does not demonstrate capability, stop and ask the instructor to resolve it through the approved Terraform/platform workflow. Do not change the CNI in this Gate.

Inspect actual DNS configuration; some environments use different DNS implementations or a custom cluster domain. The DNS probe will resolve `kubernetes.default.svc.<approved-domain>` from a workload and compare the returned address with the API Service ClusterIP, rather than merely checking for a DNS pod.

### Step 3 — Manual security review (mandatory)

Record evidence and an instructor-approved review reference for each of the following. A reference in a config file is not a cryptographic approval or evidence that the review occurred.

**Foundation:**

- Approved lab context, endpoints and GKE IDs correlated to the assigned environment.
- Versions reviewed and permitted; review existing image pins and Project 8 compatibility.
- Lab ownership, isolated scope and cost limits confirmed.

**Ingress:**

- Existing Kong is the intended lab entry point; verify actual access policy, frontend certificate, hostname, approved client reachability, and no unintended public admin endpoint or unrelated route exposure.
- Review existing Service type, load balancer/firewall scope and configuration. An HTTPS port or ready endpoint does not demonstrate certificate trust or external access restrictions.
- No publicly reachable insecure intermediate Gate 03 topology.

**RBAC:**

- Identify the deployer and the separate restricted user/service account; record which role is intended to do what.
- Verify allowed read access and expected denied actions from the restricted context via authorization reviews. Use an instructor-approved restricted context known to point to this same cluster. Do not use a student's administrator context as the restricted subject.
- Review namespace ownership, who can create workloads or change labels, policy resources and access secrets. Check RBAC and applicable Gatekeeper constraints. Do not retrieve actual secrets or execute commands into protected pods.

Example read-only authorization reviews for a designated restricted role (adapt expected outcomes to the instructor-approved role; never assume all roles are identical):

```bash
# Run only with the independently approved restricted context for this cluster.
kubectl --context "$RESTRICTED_CTX" auth can-i get pods -n falcon
kubectl --context "$RESTRICTED_CTX" auth can-i list secrets -n falcon
kubectl --context "$RESTRICTED_CTX" auth can-i create pods --subresource=exec -n falcon
kubectl --context "$RESTRICTED_CTX" auth can-i create pods --subresource=portforward -n falcon
kubectl --context "$RESTRICTED_CTX" auth can-i patch namespaces
```

The latter four should be denied for the ordinary restricted identity stipulated by this lab. Some namespaces do not exist yet; repeat scoped reviews after the namespaces exist. The instructor determines grants and assesses the actual answers. Do not use impersonation unless authorized or create overprivileged bindings to satisfy the checker.

## 5. Step 4 — Prepare the non-secret local configuration

```bash
cp requirements/lab-config.example.yaml requirements/lab-config.local.yaml
```

Edit the local file. It uses **JSON syntax inside a .yaml file** (JSON is valid YAML), deliberately allowing the validator to run without external Python dependencies. Keep double quotes and valid JSON. Do not add YAML comments or change the serialization style. Never store credentials in this file.

| Field | What to enter |
|---|---|
| lab_id | Instructor-approved lowercase unique label, e.g. lab-07 |
| project_id / cluster_name / cluster_location | Assigned GKE identity |
| expected_context / expected_api_server | Independently approved alias and exact HTTPS URL |
| expected_kube_system_uid / expected_gke_cluster_id | Approved identities from Step 1 |
| expected_kubectl_version / expected_server_version | Full reviewed gitVersion strings, including GKE suffix |
| minimum_ready_nodes | Approved minimum capacity (not a sizing guarantee) |
| namespace_creation | student or instructor |
| foundation_review_ref / ingress_review_ref / rbac_review_ref | Approved non-secret review references, finalized before sign-off |
| kong / gatekeeper | Actual approved namespace, deployments, services, webhook and HTTPS port/type |
| dns_target | Actual Kubernetes Service FQDN |
| dns_probe_image | Reviewed BusyBox-compatible image reference with SHA-256 digest |
| dns_max_age_minutes | Maximum age of completed test (default 60) |

The example placeholders are intentionally invalid. Do not invent IDs, versions or digests. The local config is ignored by .gitignore; confirm before committing. Use only approved review references; keep the supporting reports separately.

## 6. Step 5 — Run preflight

```bash
python3 gates/gate01-environment/validate.py --phase preflight
```

The validator performs a local context/endpoint check before contacting the cluster, verifies the active GCP project and GKE ID, pins all Kubernetes queries to the configured context, checks Kubernetes identity, versions, nodes, configured NetworkPolicy support, Kong/Gatekeeper deployments, endpoint readiness and Gatekeeper webhook reference. It inventories the project namespaces:

- Absent namespaces are acceptable in **preflight only**.
- Existing namespaces with different ownership labels, incorrect states or termination are a failure.
- Matching labels are not proof of ownership; verify independently.
- When student creation is required, the script checks the deployer's namespace creation permission.

A preflight exit code of zero permits proceeding **only after manual scope/ownership review**. It is not a Gate 01 final pass. If a context, identity, or security check fails/inconclusive, stop. Do not bypass the check or update the expected values to match an unapproved cluster.

## 7. Step 6 — Create project namespaces explicitly

Use a unique approved lab ID in all six templates. The renderer does not call Kubernetes:

```bash
python3 gates/gate01-environment/render.py
```

Generated resources are placed in ignored `build/gate01/`. Review the rendered YAML; do not deploy template placeholders. If you need to render again, use a new output path with `--output`, and explicitly use that path in subsequent commands.

| Namespace | Purpose | Trust label |
|---|---|---|
| falcon | Protected backend | high |
| lindworm | Protected backend | high |
| policy-system | Policy decision | high |
| ops | Policy enforcement | high |
| security-testing | Controlled temporary test workloads | low |
| security-observability | Security telemetry | high |

All six use `app.kubernetes.io/part-of: project9-opa-runtime`, `daneel.lab/id: <lab-id>`, `environment: lab` and descriptive purpose/trust-level labels. These are classification labels, **not security enforcement**. Gate 10 will use carefully governed selectors; the lab ID is not an authentication credential.

Immediately before changes, rerun preflight and recheck that your shell's CTX is the approved one. If the instructor is responsible for namespace creation, hand the rendered reviewed files to the instructor. For each *independently confirmed absent* namespace, use explicit create. Example:

```bash
kubectl --context "$CTX" create --dry-run=server -f build/gate01/namespaces/falcon.yaml
kubectl --context "$CTX" create -f build/gate01/namespaces/falcon.yaml
```

Repeat for lindworm.yaml, policy-system.yaml, ops.yaml, security-testing.yaml and security-observability.yaml **only if absent and approved**. Do not adopt or relabel an existing namespace (even if the name is familiar). If an existing namespace is confirmed owned by this lab, skip its create step. If creation reports AlreadyExists, stop and review the collision. Never recursively apply all of manifests/.

Check labels and state:

```bash
kubectl --context "$CTX" get namespaces -l app.kubernetes.io/part-of=project9-opa-runtime --show-labels
```

Record namespace UIDs and creation ownership in your approved lab inventory. The final validator records UIDs and verifies labels and Active state.

Repeat any required scoped restricted RBAC and ingress review now that the namespaces exist. Make sure your reviewed reference fields are current.

## 8. Step 7 — Demonstrate DNS from inside the cluster

The DNS probe is a single short-lived Pod in security-testing, with no service-account token, no public Service, non-root/no privilege escalation, read-only root filesystem and bounded resources/deadline. Its only command is `nslookup` against the approved Kubernetes API Service FQDN. Ensure the reviewed image supports it under these settings.

First inspect whether the temporary pod name already exists:

```bash
kubectl --context "$CTX" -n security-testing get pod gate01-dns-probe --ignore-not-found
```

If there is an existing probe, do not overwrite it. Review its ownership and follow cleanup.md before recreating it; an old or unrelated result must not count as fresh proof.

After ownership review, create the approved rendered probe:

```bash
kubectl --context "$CTX" create --dry-run=server -f build/gate01/testing/gate01-dns-probe.yaml
kubectl --context "$CTX" create -f build/gate01/testing/gate01-dns-probe.yaml
kubectl --context "$CTX" -n security-testing get pod gate01-dns-probe -w
```

Record the UID of the created probe in your lab inventory (`kubectl --context "$CTX" -n security-testing get pod gate01-dns-probe -o jsonpath='{.metadata.uid}'`). Stop watching once the Pod is Succeeded (Ctrl+C), or promptly if Failed. The deadline bounds runtime after scheduling; image pull/scheduling may still require troubleshooting. You can also poll with `kubectl get pod`. Do not wait indefinitely.

```bash
kubectl --context "$CTX" -n security-testing logs gate01-dns-probe
kubectl --context "$CTX" -n default get service kubernetes -o jsonpath='{.spec.clusterIPs}'
echo
```

The expected name should resolve to the Service ClusterIP (or one of its IPs). The script checks the approved image and command, Pod safety settings, Succeeded/exit-zero status, completion age, and matching answer after the requested name; it does not confuse the DNS resolver address with the answer. If your approved image emits different nslookup formatting, review and update tests/checker rather than declaring a false pass.

This demonstrates DNS from this probe at this time. It does not prove DNS from every future workload or any NetworkPolicy allow/deny rule.

## 9. Step 8 — Final validation

Leave the fresh completed DNS probe available until the final validator captures evidence.

```bash
python3 gates/gate01-environment/validate.py --phase final
```

### Automated checks

| Check | Purpose | Threat reference |
|---|---|---|
| G01-01–06 | CLI availability, context, secure endpoint, project, cloud cluster identity and Kubernetes UID | TM-031, TM-003 |
| G01-07–09 | Exact version pins, healthy nodes, GKE configured policy capability | TM-026, TM-028 |
| G01-10D/S, 11D/S, 12 | Kong/Gatekeeper readiness, endpoint addresses and matching webhook reference | TM-006, TM-004, TM-028, TM-026 |
| G01-13.1–6 | Six namespaces with expected labels and Active state | TM-006, TM-031 |
| G01-14 | Conditional preflight namespace creation permission | TM-025, TM-031 |
| G01-15.1–5 | Current deployer Gate 02 create-deployment/service and DNS log permissions | TM-025, TM-027 |
| G01-16 | Fresh in-cluster DNS proof | TM-028 |
| G01-M01 | Mandatory instructor review outside automated scoring | TM-003, TM-006, TM-025, TM-027, TM-031 |
| G01-M02 | Actual NetworkPolicy enforcement deferred to Gate 10 | TM-028 |

Deployment readiness is a snapshot; it does not establish all Project 8 admission enforcement. An API permission review does not prove all workload privileges or application authorization. These limitations are documented for later Gates.

| Automated exit code | Result |
|---|---|
| 0 | All applicable automated mandatory checks passed |
| 1 | At least one mandatory check failed |
| 2 | Mandatory evidence missing/inconclusive, invalid config or evidence write failure |

A manual REVIEW is not a PASS. Exit 0 is **necessary but not sufficient** for Gate completion. Complete the instructor reviews, cleanup and SpeechOPS. An early identity failure deliberately skips later checks, which remain unassessed.

### Evidence

The validation script writes a unique folder under `evidence/gate01-<lab-id>-<UTC>-<random>/`:

```text
run-metadata.json
gate-results.json
gate-report.md
junit.xml
sha256-manifest.txt
```

Reports contain status, stable check IDs, threat IDs, namespace UIDs and sanitized diagnostic summaries; no raw CLI results or stderr are stored. Review output for environment sensitivity before instructor submission. Record the reviewed Git revision and manual evidence alongside the final run using the approved submission process. The reports have no policy revision yet.

Verify digest integrity against a trusted reference, e.g. on Linux/Git Bash where sha256sum is available:

```bash
cd evidence/<actual-run-id>
sha256sum -c sha256-manifest.txt
```

Replace the angle-bracket path with the actual directory, then return to the project root. A hash is not proof of authenticity; protect the reference.

### Checker development tests (optional student programming exercise)

```bash
python3 -m unittest discover -s tests/unit -p test_gate01_validator.py
```

These tests simulate CLI responses and never contact GCP or Kubernetes. They test the validator, not the live cluster. Explain at least one positive test and two failure/inconclusive tests.

## 10. Troubleshooting

| Symptom | Next action |
|---|---|
| Wrong context / endpoint / UID / project | Stop; compare against instructor inventory; correct the authorized login/configuration. Never disable TLS. |
| GKE describe unavailable | Check authorized account, project/location and container.clusters.get access. |
| Version drift | Review compatibility and obtain new approved pins; avoid blind upgrades/downgrades. |
| Nodes NotReady / insufficient capacity | Inspect assigned node health; resolve infrastructure through approved process. |
| Kong or Gatekeeper missing/unready | Review Project 8, actual namespace/deployment/service, rollout state and permissions. Do not install duplicates. |
| No ready endpoint addresses | Review Service selectors, Deployment readiness and EndpointSlices. |
| Existing namespace collision | Stop; do not adopt or relabel; instructor resolves ownership/naming. |
| NetworkPolicy configuration unknown/off | Ask platform owner to confirm capability; defer actual enforcement to Gate 10. |
| DNS probe pending/failed | Inspect approved pod events, schedule capacity, registry permissions, digest, security settings, DNS configuration. Do not run a privileged probe to “fix” it. |
| Reviewer permission denied | Obtain the narrow required read/review permission or ask instructor to do the check. Do not grant yourself cluster-admin. |
| INCONCLUSIVE | Supply missing evidence safely; never convert missing proof to PASS. |

## 11. Definition of Done

- [ ] Foundation and approved version/identity contracts reviewed (KONG-1).
- [ ] Preflight passed for assigned lab; no shared infrastructure changed.
- [ ] Existing Kong/Gatekeeper and CNI configuration checked.
- [ ] Six project namespaces verified with correct labels, ownership, state and UIDs.
- [ ] Restricted RBAC and gateway exposure manual review completed.
- [ ] Fresh DNS proof and final automated checks pass; evidence reviewed and retained.
- [ ] Temporary DNS probe removed following cleanup.md; protected project namespaces retained for Gate 02.
- [ ] SpeechOPS demonstrated and reviewed by instructor.
- [ ] Relevant findings or exceptions recorded under KONG-2; no unverified mandatory check represented as passing.

**Next:** Gate 02 — Falcon and Lindworm ([KONG-3](https://theowaf.atlassian.net/browse/KONG-3)). Do not create the applications before this Gate is signed off.

## Primary references

- [GKE Dataplane V2](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/dataplane-v2)
- [GKE cluster API fields](https://docs.cloud.google.com/kubernetes-engine/docs/reference/rest/v1/projects.locations.clusters)
- [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Kubernetes authorization and access reviews](https://kubernetes.io/docs/reference/access-authn-authz/authorization/)
- [Gatekeeper documentation](https://open-policy-agent.github.io/gatekeeper/)
