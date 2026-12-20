# SpeechOPS — Gate 03 · Kong Authentication

## Objective

Explain precisely what Kong authentication accomplishes, what it does not, and how the engineer verified it. Recruiters do not want a recital of plugin names; they want an engineer who can explain a security boundary and how it fails.

## 60-second recruiter answer (model, not a script to memorize)

"I integrated Kong with two private Kubernetes APIs using distinct Consumers and generated API keys. I enforced verified HTTPS, restricted keys to a request header, hid credentials from upstream requests, and avoided anonymous fallback. I tested missing, invalid, and valid credentials, including attempted consumer header spoofing. I correlated gateway-path requests with independent backend logs and identity observations. I rotated one consumer's key and proved the old key was rejected while the replacement worked. The exercise also demonstrated a critical gap: an authenticated consumer could still perform simulated operations in either kingdom. I would introduce a policy decision point and an enforcement point to implement resource-scoped authorization, and network controls to prevent alternate paths."

## Whiteboard exercise (3–5 minutes)

Draw the three Consumers, private HTTPS tunnel, key-auth plugin, two kingdom routes, distinct ports, and temporary identity observer. Walk a valid Chewbacca request to Lindworm's simulated restart. Mark the missing authorization decision. Draw where the later PEP and OPA will sit. Show TLS termination and the documented internal HTTP lab exception.

## Demonstrate evidence (5 minutes)

Use actual evidence, not the local unit test fixture.

1. Approved Gate 02 run, private gateway UID, class and CA review.
2. Three Consumer identities and exact Secret references (names only). Never display credentials.
3. One missing key rejection and one valid credential success; show the trace and independent logs.
4. A duplicate/mixed-case identity spoof attempt and the observed canonical Consumer username and ID.
5. A successful authenticated cross-kingdom simulated operation that would later be denied.
6. Baseline and final old-key rejection plus replacement success.
7. Old-key and observer cleanup, and the remaining explicitly isolated direct routes.

## Interview drills

| Question | Reasoning expected |
|---|---|
| Authentication vs authorization? | Who are you vs what can you do on this resource? |
| Why Kong? | Central reverse proxy, routing and common access controls; not the business policy decision point. |
| Why KongConsumer? | A gateway-authenticated identity with registered credentials; not a Kubernetes ServiceAccount or automatic role grant. |
| Why a separate Secret per Consumer? | Independent credential lifecycle, attribution and revocation. |
| Are Kubernetes Secrets encrypted by default just because they are encoded? | No. Review encryption at rest, RBAC, audit and secret management. |
| Why key only in header? | Reduce URL/body key leakage; still use TLS and log redaction. |
| Why hide credentials upstream? | Backend does not need the API key; reduce exposure. |
| Why verify the CA and hostname? | Encryption without peer verification can protect a connection to the wrong endpoint. |
| Why bind the tunnel to localhost? | No public listener for this temporary exercise; it is not a substitute for network policy. |
| Is X-Consumer-Username proof of identity by itself? | No; trust only authenticated gateway propagation on a protected path, with ambiguity/spoof tests. |
| Why test duplicate and mixed-case headers? | Prevent conflicting or attacker-controlled identity values from surviving or confusing the next component. |
| Does a 401 demonstrate rejection before backend execution? | Status is one signal; match negative traces against independently observed logs, acknowledging completeness limits. |
| Why test old and new keys? | New key success alone does not establish old-key revocation. |
| Why only one gateway Pod in this lab? | Bounded proof of the tested data plane; in HA, test all applicable instances/propagation. |
| Why is authenticated HK-47's simulated write still accepted? | Identity only; no operation policy enforced. |
| What about a user who can talk directly to backend ClusterIP? | Kong can be bypassed unless network/service access and workload identity are controlled. |
| Difference between 401 and 403 here? | 401 for missing/invalid identity; 403 for a valid identity denied by the later authorization policy. Other HTTP codes may describe transport/routing failures. |
| What must happen in Gate 09? | Remove direct legacy routes; route protected operations through PEP and prove actual trusted identity/decision/dispatch behavior. |

## Assessment

| Area | Points |
|---|---:|
| Correct architecture and trust boundaries | 20 |
| TLS and key lifecycle/security | 20 |
| Accurate 49/52-case evidence interpretation | 25 |
| Spoofing and revocation reasoning | 20 |
| Business value and handoff | 15 |

Pass target: 80/100, all mandatory live checks and instructor sign-off. Critical misconceptions require correction and reassessment: treating a key/header as role authorization, claiming namespace or ClusterIP as complete isolation, displaying credentials, bypassing certificate verification, claiming local tests prove live gateway behavior, or claiming key rotation without actual old-key rejection.
