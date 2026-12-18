# SpeechOPS — Gate 02 · Falcon and Lindworm

## Objective

A student must demonstrate a working backend architecture, interpret actual evidence, and explain the business value in normal language. Strong coding skills are not a substitute for being able to explain a system to a hiring manager.

## 60-second recruiter answer (model, not a memorization exercise)

"I built two independent internal APIs on Kubernetes using one versioned FastAPI container image. Falcon and Lindworm run in separate namespaces with dedicated service accounts and ClusterIP Services. I used non-root containers, disabled automatic service account token mounting, set resource limits, and enabled readiness, startup, and liveness probes. I tested the actual service endpoints from inside the cluster and correlated each successful operation with an independent structured log receipt. Then I deliberately replaced one disposable Falcon Pod with approval and verified that the Deployment recreated it while Lindworm stayed unchanged. I now have a predictable backend layer ready for centralized policy enforcement. I did not claim that the backends themselves are authorized or network isolated yet."

## Whiteboard exercise (3–5 minutes)

Without notes, draw: two namespaces, two service accounts, two Deployments, two ClusterIP Services with their ports, one shared image digest, an internal probe and two receipt streams. Trace a POST /write from the probe to Falcon and explain where its trace ID and receipt appear. Show where Kong, the enforcement point and runtime OPA will be introduced later.

## Evidence demonstration (5 minutes)

Bring the student's actual preflight, verify and final evidence. Identify:
1. The exact approved Gate 01 run and why a wrong-cluster guard matters.
2. Both workload/service identities, ready endpoints and image digest.
3. One successful response with its matching backend log receipt, including trace, event and Pod IDs.
4. One negative test, its HTTP status and its limited negative-receipt evidence.
5. Falcon's original and replacement UIDs, the unchanged Deployment UID, unchanged Lindworm UID, and the fresh probe run ID.
6. Human review and cleanup reference. Clearly distinguish an automated result from instructor approval.

## Interview drills

| Question | Expected reasoning |
|---|---|
| Why two Deployments but a single image? | Reuse an interface and artifact; separate workload lifecycle, config and identity. |
| What is a ClusterIP Service? | An internal service address and stable routing abstraction; not an authentication mechanism. |
| Do namespaces prevent all traffic crossing? | No; explicit enforceable NetworkPolicies and appropriate network architecture are required. |
| What is the difference between a Deployment and a Pod? | Desired state/controller; a Pod is a replaceable instance. |
| What are readiness, liveness and startup probes? | Readiness controls eligibility for traffic; liveness can trigger restart; startup allows initial startup before the other probes. |
| Why the service-account token restriction? | Application does not need Kubernetes API credentials; avoid unnecessary token exposure. |
| Why a digest instead of latest? | Reproducible artifact identity; not proof the artifact is safe. |
| What does /restart actually do? | Simulated receipt only. The real controlled recovery was a separate approved Pod deletion. |
| Why was simulated delete allowed today? | Baseline backend contract in isolated lab; future runtime policy denies delete to every identity. |
| How can I prove that a request reached the backend? | Correlate the response with an independently retrieved event receipt and actual Pod UID. |
| Trace ID versus event ID? | Trace correlates the request; event uniquely identifies the receipt. Neither authorizes a caller. |
| How would a security team use the log? | Correlate outcomes, investigate discrepancies, prioritize incidents, retain approved evidence. |
| Does the SHA-256 manifest prove no one changed evidence maliciously? | No: checksums detect mismatches against a trusted reference; signing/access/immutable storage are separate controls. |
| Why isn't OPA already enforcing access? | Admission Gatekeeper and runtime authorization have different scopes. This Gate establishes the behavior that will be governed. |
| A Service returns a timeout but Pod is Running. What now? | Check readiness, endpoints, selector, named port, DNS, current network policy and logs in order. |
| What would a CISO want to know? | Which resources, scope, artifact, operation evidence, failure behavior, unresolved risks and responsible approver. |

## Scoring rubric

| Competency | Points |
|---|---:|
| Correct architecture and clear explanation | 20 |
| Deployment and hardening rationale | 20 |
| Accurate interpretation of actual HTTP/receipt evidence | 25 |
| Recovery demonstration and limits | 20 |
| Practical business value and future governance | 15 |

Target: at least 80/100 **and** all mandatory automated checks and instructor review. Critical misconceptions must be corrected and re-evaluated: treating ClusterIP/namespace/trace as authorization, claiming simulated mutations actually occurred, claiming cryptographic proof from unsigned hashes, or treating a PASS generated from synthetic fixtures as live GKE evidence.

Do not memorize the model answer. Explain why the choices mattered, what failed, what you did to fix it and what remains to be secured.
