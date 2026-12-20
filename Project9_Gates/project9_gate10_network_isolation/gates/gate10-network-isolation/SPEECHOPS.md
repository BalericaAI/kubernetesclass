# SpeechOPS — Gate 10: Network Isolation

## 90-second interview answer

> Authentication proves identity, authorization decides permission, and network isolation restricts which workloads can establish a connection. In our GKE lab, I used a default-deny ingress and egress posture for four dedicated namespaces and allowed only the reviewed Kong-to-PEP and PEP-to-OPA/backend paths, plus minimum DNS. I first established that the test endpoints were reachable; then applied the policies and retested exactly the same live identities and endpoints. Four approved paths worked and sixteen unauthorized paths timed out; the full 40-case application authorization regression still worked, with 18 independent backend receipts. I also checked that OPA's decision token cannot read administration endpoints. This minimizes lateral movement. It doesn't replace RBAC, mTLS, API authorization or workload admission controls.

## Demonstration

1. Draw Kong → PEP; PEP ↔ OPA; PEP → Falcon and Lindworm. Draw Chopper with blocked direct paths.
2. Show the exact reviewed NetworkPolicy peer combining namespace AND Pod selectors. Explain default deny and additive grants.
3. Compare B05 or B06 baseline connected to final timeout; show same target UID and IP and positive PEP control.
4. Explain A01 real gateway operation matrix and distinguish 401/403 from TCP connection failure.
5. Show why permitted OPA network access does not grant its admin API permission.
6. Explain why testing a stopped Service, a misspelled DNS name or a node port-forward is not proof of CNI enforcement.
7. Explain how the design helps incident responders and security auditors.

| Interview question | Expected answer |
|---|---|
| Isn't ClusterIP secure? | It is internal addressing, not an access control by itself. |
| Does NetworkPolicy require a CNI? | A supporting network implementation must enforce the object. |
| Are namespaceSelector and podSelector in separate list items AND? | No, each list item provides an alternative. Put both in one peer. |
| Why not just default-deny? | Required application flows and DNS must be restored narrowly. |
| Does deny override an allow in a second policy? | Standard policies are additive; a matching allow can open the connection. |
| Why two directions? | Isolated source egress and isolated destination ingress must both permit the connection. |
| What is RBAC doing? | Governing Kubernetes API permissions such as create/patch/exec; not ordinary Pod traffic. |
| What if a user spoofs PEP labels? | Label-based policies depend on controls over workload mutations; mTLS and OPA provide other layers. |
| What is Chopper's TCP timeout proving? | On the stable previously reachable test target, the tested new connection was blocked. It alone does not prove every path or layer. |
| Do you allow every network destination because AI needs it? | No; apply a reviewed minimal egress path and keep AI advisory. |

## Grading (100)

- Correct architecture and traffic flow: 20
- Correct selectors and additive policy semantics: 20
- Baseline vs final proof, numeric addresses, stable peers: 25
- Distinguish RBAC, NetworkPolicy, mTLS and OPA: 20
- Residual risk, business impact and evidence limitations: 15

Pass ≥80 with no critical misconceptions. Critical failures: claim ClusterIP alone is isolation; use port-forward as a negative CNI test; claim 403 proves network block; remove unowned policies or deem privileged/host-network paths protected; broaden egress indiscriminately or allow AI to override policy.

Business value: reduce lateral movement, enforce intended trust boundaries, preserve application availability and produce repeatable control evidence for auditors and interviews.
