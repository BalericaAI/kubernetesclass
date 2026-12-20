# Project 9 — Gate 10: Network Isolation

**Epic:** [KONG-11](https://theowaf.atlassian.net/browse/KONG-11)  
**Prerequisite:** Gate 09 final PASS and instructor acceptance.  
**Goal:** Close the direct network paths around our approved Kong → PEP → OPA/backend architecture, and prove that normal application traffic still works.

## 1. The problem in ordinary words

Imagine that a company hires a security guard to check badges at the front door. If anyone can walk through an unlocked back door, the guard's excellent training is irrelevant.

Kong checks the badge. PEP enforces OPA's authorization decision. NetworkPolicies close the back doors that other ordinary Pods might use to contact Falcon, Lindworm, OPA or PEP directly. This is defense in depth: the controls have different responsibilities and they reinforce each other.

A ClusterIP Service is internal, not inherently authorization-protected. Creating a NetworkPolicy object also does not prove enforcement: the cluster's CNI must actually enforce it. Kubernetes NetworkPolicies are additive; another matching allow policy could expand the effective access. For this reason, we verify the entire policy inventory of the dedicated namespaces.

## 2. Approved architecture and traffic matrix

```mermaid
flowchart TD
    U[Authorized client] -->|HTTPS key-auth| K[Kong - existing namespace]
    K -->|TCP 8080 / mTLS| P[PEP - ops]
    P -->|TCP 8181 / HTTPS decision| O[OPA - policy-system]
    P -->|TCP 12000| F[Falcon - falcon]
    P -->|TCP 3653| L[Lindworm - lindworm]
    P -->|UDP and TCP 53| D[kube-dns - kube-system]
    C[Chopper - security-testing] -. blocked .-> P
    C -. blocked .-> O
    C -. blocked .-> F
    C -. blocked .-> L
    R[Rogue Pod - ops] -. blocked .-> P
    F -. blocked .-> L
    L -. blocked .-> F
```

| Source | Destination | Port | Decision |
|---|---|---:|---|
| Approved Kong proxy labels, approved Kong namespace | PEP | TCP 8080 | Allow at PEP ingress |
| Approved PEP labels, ops | OPA | TCP 8181 | Allow at both PEP egress and OPA ingress |
| Approved PEP labels, ops | Falcon | TCP 12000 | Allow at both ends |
| Approved PEP labels, ops | Lindworm | TCP 3653 | Allow at both ends |
| Approved PEP only | kube-dns Pods in kube-system | UDP/TCP 53 | Required DNS |
| Other ordinary Pods | protected services | any | Deny absent other explicit exceptions |

The four protected namespaces are ops, policy-system, falcon and lindworm. The renderer generates four default-deny policies (both ingress and egress), seven directional application allow policies, and one DNS egress policy: **12 total**. Kong, kube-system, security-testing and security-observability are **not** default-denied or changed by this gate. We constrain traffic arriving at PEP, not Kong's global egress. Shared platform components must not be broken.

An example of an approved OPA ingress (illustrative lab labels, do not apply):

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: gate10-allow-pep-to-opa
  namespace: policy-system
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/part-of: project9-opa-runtime
      app.kubernetes.io/name: opa-runtime
      app.kubernetes.io/component: policy-decision
      daneel.lab/id: example-lab
  policyTypes:
    - Ingress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: ops
              daneel.lab/id: example-lab
          podSelector:
            matchLabels:
              app.kubernetes.io/part-of: project9-opa-runtime
              app.kubernetes.io/name: policy-enforcement-point
              app.kubernetes.io/component: pep
              daneel.lab/id: example-lab
      ports:
        - protocol: TCP
          port: 8181
```

The namespaceSelector and podSelector are in the **same peer**: both must match. Making them two list items would create alternatives (OR), much broader than intended. The corresponding PEP egress policy is also required. Return traffic for allowed connections is implicitly permitted; no extra reverse allow is necessary.

## 3. Required preparation — do not use a shared or production cluster

- Accepted Gate 09 final evidence, earlier local config/plan/evidence/release files, original OPA credential/CA, Gate 09 TLS files and active API keys (Chewbacca v3, Malgus v1, HK-47 v1, Chopper v1). Cleanup of revoked key v2 is fine; Gate 10 never needs the old key.
- Same approved GKE project/context/cluster/version; configured GKE Dataplane V2 or supported GKE NetworkPolicy CNI. Do not change node networking or enable a CNI during this gate.
- Dedicated exclusive protected namespaces; no unreviewed workloads, policies, scheduled deployments or other traffic. Existing Project 8 policies in these namespaces block preflight; do not delete them to force PASS. Instructor must review a compatible environment first.
- Standard cluster-hosted kube-dns, ordinary single-stack IPv4 Pods/Services, selector k8s-app=kube-dns, PEP resolv.conf points to its Service IP. NodeLocal DNSCache, Cloud DNS and dual-stack require a reviewed variant; halt rather than adding 0.0.0.0/0 to allow DNS.
- Actual Kong private Service selector must match only the approved proxy Pod and its Deployment. No hostNetwork Pods, no externalIPs/NodePorts on protected targets; instructor reviews other APIs, privileged Pod permissions, namespace/label mutation, endpoint mutation and alternative exposure.
- Instructor/operator identity may read cluster state and use pods/exec and local port-forward for this lab. This capability is privileged, not a student application's permission. NetworkPolicy does not protect API-server-mediated exec/port-forward or protect against hostile nodes, hostNetwork exceptions or control-plane/cluster-admin abuse.
- Python and CLI prerequisites from earlier gates. No new image build is needed: two tiny tokenless, non-listening test Pods reuse the reviewed Gate 02 Python image digest. Their only function is to originate bounded lab TCP tests. Do not mount secrets into them.
- Review quotas, limit ranges and any admission constraints. Do not weaken Gatekeeper/RBAC to deploy probes. Ensure legitimate Pods do not depend on outbound services other than those explicitly listed. A brief interruption during policy rollout is possible.

Run from the root of Project 9:

```bash
export CTX='REPLACE_WITH_APPROVED_CONTEXT'
export KONG_NS='REPLACE_WITH_APPROVED_KONG_NAMESPACE'
export KONG_SVC='REPLACE_WITH_APPROVED_KONG_PROXY_SERVICE'
G=gates/gate10-network-isolation
kubectl config current-context
gcloud config get-value project
kubectl --context "$CTX" get networkpolicy -A
kubectl --context "$CTX" -n "$KONG_NS" get svc "$KONG_SVC" -o jsonpath='{.spec.selector}'
echo
kubectl --context "$CTX" -n kube-system get svc kube-dns
kubectl --context "$CTX" -n kube-system get pods -l k8s-app=kube-dns
```

## 4. Render and approve the plan

```bash
mkdir -p build
cp requirements/gate10-config.example.yaml build/gate10-config.local.yaml
# Edit accepted gate09 final run ID, instructor approval, review references,
# and EXACT live Kong Service selector (not a guessed app name).
python "$G/render.py"
python "$G/validate.py" --phase preflight
PRE='REPLACE_WITH_GATE10_PREFLIGHT_PASS_RUN_ID'
```

The renderer verifies prior evidence and produces one manifest per policy under build/gate10/policies, four Pod/ServiceAccount manifests under build/gate10/probes, and plan.json with source/config/manifest hashes. It does not touch the cluster. Preflight checks original resource identities, CNI configuration, private Kong gateway, precise selector, expected live endpoints, standard DNS, reserved probe names and absence of extra policies/workloads. Review private evidence; human approval is mandatory.

Optional server-side dry runs using the approved context:

```bash
kubectl --context "$CTX" create --dry-run=server -f build/gate10/policies/
kubectl --context "$CTX" create --dry-run=server -f build/gate10/probes/gate10-chopper-sa.yaml
kubectl --context "$CTX" create --dry-run=server -f build/gate10/probes/gate10-rogue-ops-sa.yaml
```

Do not recursively apply all manifests. In particular, never reinstall Gate 03 legacy routes or re-render an earlier PEP image.

## 5. Establish positive baseline before installing isolation

```bash
kubectl --context "$CTX" create -f build/gate10/probes/gate10-chopper-sa.yaml
kubectl --context "$CTX" create -f build/gate10/probes/gate10-rogue-ops-sa.yaml
kubectl --context "$CTX" create -f build/gate10/probes/gate10-chopper-pod.yaml
kubectl --context "$CTX" create -f build/gate10/probes/gate10-rogue-ops-pod.yaml
kubectl --context "$CTX" -n security-testing wait pod/gate10-chopper --for=condition=Ready --timeout=120s
kubectl --context "$CTX" -n ops wait pod/gate10-rogue-ops --for=condition=Ready --timeout=120s
python "$G/validate.py" --phase baseline --previous-run "$PRE"
BASE='REPLACE_WITH_GATE10_BASELINE_PASS_RUN_ID'
```

These Pods have no listener, credentials, token or privileged capabilities. Their names describe their training role; Chopper the probe Pod is not the same identity as Chopper the Kong Consumer. The baseline proves all twenty logical paths are reachable at TCP or authenticated application level before policies. A TCP connection to a TLS port is not authentication. It does not send application data. The forty authorized/denied operation tests through the real gateway should still pass as in Gate 09.

If baseline is not PASS, do not install policies and later claim timeout as proof of isolation. Resolve the existing connectivity problem with instructor; don't remove existing protections. Keep the lab private.

## 6. Install the approved policy set

Review hashes, context and all manifests against accepted preflight and baseline. Use a maintenance window; changes can cause temporary isolation while rules reconcile. Apply narrowly scoped allow rules before namespace-wide default denies. A first allow policy itself can isolate selected Pods for that direction, so this order does not guarantee uninterrupted traffic.

```bash
for file in build/gate10/policies/*--gate10-allow-*.yaml; do
  kubectl --context "$CTX" create -f "$file" || break
done
# Verify every allow policy exists and reconciles before continuing.
for ns in ops policy-system falcon lindworm; do
  kubectl --context "$CTX" -n "$ns" get networkpolicy
done
# After instructor review:
for file in build/gate10/policies/*--gate10-default-deny.yaml; do
  kubectl --context "$CTX" create -f "$file" || break
done
for ns in ops policy-system falcon lindworm; do
  kubectl --context "$CTX" -n "$ns" get networkpolicy
done
```

Stop on any failure. Do not delete policies or open the namespace to make tests pass. Wait for datastore/CNI reconciliation; observe actual behavior using the final test. Some implementations do not guarantee how existing connections are handled when policies change; tests create new TCP connections.

## 7. Final matrix — actual CNI enforcement

```bash
python "$G/validate.py" --phase final --previous-run "$BASE"
```

| Cases | Source → target | Method | Expected final |
|---|---|---|---|
| A01 | Kong → PEP | Real HTTPS through Kong, full 40-case operation matrix | Allow approved path |
| A02 | PEP → OPA | Service and both Ready Pod IPs | Allow TCP |
| A03 | PEP → Falcon | Service and Pod IP | Allow TCP |
| A04 | PEP → Lindworm | Service and Pod IP | Allow TCP |
| B01–B08 | Chopper → PEP, OPA, Falcon, Lindworm | Separate Service-IP and all Pod-IP case for each destination | 8 block |
| B09–B12 | Rogue ops Pod → those four services | Service IP, same namespace does not confer trust | 4 block |
| B13–B14 | Falcon → Lindworm and OPA | Service + every Pod IP | 2 block |
| B15–B16 | Lindworm → Falcon and OPA | Service + every Pod IP | 2 block |

**20 logical checks = 4 allow and 16 block.** Each TCP target receives two bounded new connection attempts (1.5s timeout per attempt); endpoint groups include all Ready replicas. Validator uses numeric IPv4 addresses discovered from the exact accepted Services and Pod UIDs, not DNS failures. It rechecks positive targets after negatives, checks DNS resolution, and confirms workload/Service/policy identity stability. A TCP timeout is required for a negative in this standard drop-based lab. An unexpected refusal, unreachable error, exec error or changed Pod is inconclusive, not a pass. This is not a universal implementation-independent network oracle; consult policy flow logs when diagnosis is inconclusive.

The 40 authenticated operation regression is separate from the 20 network case count: **18 allowed/22 denied**, 18 independently correlated backend receipts, no extra dispatch. It proves the real Kong→PEP→OPA→backend route remains working without relaxing IAM. Positive tests originate from the actual approved source workload (Kong through the edge; PEP via controlled operator exec), not from arbitrary helper Pods mimicking trusted labels. Gateway port-forward is only the test ingress into the private Kong proxy; it is not used to test blocked Pod-level paths.

**Separate checks:**
- DNS resolution from PEP to all three approved downstream Services.
- OPA port 8181 is authorized from PEP, but its scoped decision token still cannot read /v1/policies, /v1/data or /metrics. The validator runs read-only GETs against the Service and each replica, retaining TLS hostname verification. Expect nine HTTP 401 responses. NetworkPolicy cannot control these L7 paths; OPA API authorization does.
- TCP-only probes cannot cause backend operation events; before/after logs must show no extra events. Evidence is restricted to lab identifiers, addresses, status and trace/receipt IDs. Treat addresses/topology as internal.

## 8. Evidence, troubleshooting and acceptance

Each run writes run-metadata.json, gate-results.json, gate-report.md, junit.xml, sanitized-events.jsonl and sha256-manifest.txt under evidence/gate10-*. Exit 0 = PASS, 1 = FAIL, 2 = INCONCLUSIVE. Retain file hashes and instructor signoff separately; a checksum alone is not authenticity.

| Symptom | Investigate |
|---|---|
| All TCP paths still connect | CNI actually enforcing? Wrong cluster? Additive extra policy? Selector mismatch? |
| PEP cannot reach OPA | Both ingress and egress, TCP port, labels, endpoints, TLS and decision credential |
| Kong returns 502 | Exact Kong namespace/Pod selector, PEP ingress 8080, upstream mTLS |
| DNS resolution breaks | PEP DNS egress, actual resolver and DNS type; do not allow all egress |
| Chopper receives 403 rather than timeout | Network path was reachable; app denied access, not CNI isolation |
| Refused or missing endpoint | Fix service liveness first; result is not proof of policy |
| OPA admin GET 200 | Failure at L7 authorization even if correct TCP rule exists; halt |
| Unexpected existing policy | Review additive grants; don't delete unowned objects |

Optional instructor extension: GKE Dataplane V2 NetworkPolicy logging can provide additional flow-level evidence when supported and configured, subject to Cloud Logging access, retention and cost. Do not turn on logging across the entire cluster simply for the lab.

### Definition of Done

- [ ] Gate 09 acceptance and preflight/baseline/final hash chain verified.
- [ ] 12 owned exact policies; no unexpected additive policies in the four protected namespaces.
- [ ] 20 baseline paths reachable; final four allowed, sixteen blocked.
- [ ] All 40 edge authorization requests correct, exactly 18 independent execution receipts.
- [ ] DNS and nine admin denials correct; stable live identities.
- [ ] Probe cleanup, approved retention and instructor SpeechOPS signoff.
- [ ] Review trust of labels and workload identity, privileged API access, node exceptions and other APIs. Keep environment private.

This proves the **tested traffic paths** on ordinary Pods in this lab. It is not complete zero-trust certification, not encryption, not proof against a compromised trusted PEP, not proof of every protocol or workload, and not an isolated independent demonstration of both directions for every blocked flow. Policy source/destination labels are not cryptographic identities: protect create/patch workloads, namespaces and selectors using RBAC/admission. Traffic to/from the local node has NetworkPolicy exceptions. Host-network behavior and control-plane-mediated access are beyond this standard Pod policy. The approved Kong namespace is outside our egress scope; the PEP-to-backend hop still uses private HTTP. Gate 11 will add intelligence and evidence correlation, without changing deterministic execution authority.

## References
- [Kubernetes NetworkPolicies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [GKE network policy logging](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/network-policy-logging)
- [GKE networking best practices](https://docs.cloud.google.com/kubernetes-engine/docs/best-practices/networking)
- Prior gates, project architecture and threat model.
