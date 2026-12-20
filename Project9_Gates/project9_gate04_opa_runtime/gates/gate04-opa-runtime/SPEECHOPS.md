# SpeechOPS — Gate 04 · OPA Runtime

## Recruiter answer (60 seconds)

"I deployed standalone OPA as a policy decision point on Kubernetes, separate from Gatekeeper admission. Two hardened OPA replicas share a private HTTPS Service and an immutable, reviewed, versioned policy/data release. The initial business policy explicitly denies every operation. I separately configured API authorization, allowing a generated decision-client credential to query only the decision and revision endpoints, not to read arbitrary data or write policies. I verified both replicas individually instead of assuming a load-balanced Service reached both. I confirmed their active revision, default-deny results and management API rejections, then replaced one approved disposable Pod and repeated verification. OPA is not yet the enforcement point: the upcoming Python PEP must interpret the exact Boolean decision and fail closed if the dependency is unavailable."

## Whiteboard exercise (3–5 minutes)

Draw the existing Kong-to-backend authentication-only routes on one side, and the separate OPA runtime Service and two replicas on the other. Show shared immutable ConfigMap, TLS Secret, dedicated service account, and test client. Draw the future PEP between the gateway and backends. Annotate HTTP 200 result:false versus HTTP 401 from OPA API authorization versus future PEP 403/503. Explain how a future policy revision reaches both replicas.

## Evidence demo (5 minutes)

1. Approved Gate 03 and Gate 01 namespace identity evidence; image/CLI version review.
2. Actual local OPA check/rego test results, two source policy files and exact active release revision.
3. Kubernetes Deployment/Service/EndpointSlice UIDs and both Ready Pods.
4. One synthetic valid operation that yields false; one valid decision credential denied a canary API write; no raw credential on screen.
5. Per-replica revision and all 108-case verify evidence.
6. Original and replacement Pod UIDs, unchanged remaining replica, new probe and final evidence.
7. Unimplemented PEP and NetworkPolicy controls and cleanup proof.

## Interview questions

| Question | Expected reasoning |
|---|---|
| What does OPA do? | Evaluates policy against inputs and trusted data, returns decision; doesn't automatically execute or enforce. |
| Gatekeeper versus runtime OPA? | Kubernetes object admission/audit versus request-level application policy decision. |
| PDP versus PEP? | The PDP decides; the PEP validates requests and enforces the result before dispatch. |
| Why default deny? | Missing rules or unknown identity must not grant access. |
| Why separate business and OPA API authorization policies? | Authorization of an operation differs from permission to call/query/modify the policy server. |
| Does valid decision token authorize delete on Lindworm? | No; it only authorizes a constrained decision API request. |
| Why are administrative API writes blocked even for valid decision client? | Prevent privilege escalation through modifying data or policy; release path is separate. |
| Does ClusterIP prevent bypass or manipulation? | No; network, API authorization, workload identity and RBAC have distinct roles. |
| Why TLS internally? | Verify peer identity and protect bearer credentials/inputs in transit; don't turn off verification. |
| Why two replicas? | Controlled redundancy and independent runtime consistency; not a guarantee of HA or multi-zone. |
| Why inspect every replica? | Load-balanced calls may repeatedly hit one replica; matching revision and decisions must be verified per instance. |
| Why immutable ConfigMaps and content-addressed names? | Reproducible reviewed releases, change control and drift evidence. Not cryptographic signatures. |
| Why not update Rego through PUT /v1/policies in runtime? | That is a privileged management path; change must be reviewed and deployed through controlled release. |
| What does 200 result:false mean? | Policy evaluated successfully and explicitly denied input; future PEP returns 403/no dispatch. |
| What if OPA returns 401, timeout, result:null or result:"true"? | Indeterminate decision; future PEP returns 503/no dispatch, not allow. |
| Does Pod readiness prove correct policy revision? | Health is only availability; verify exact runtime revision and behavior on each instance. |
| What did the controlled replica deletion prove? | Deployment reconciles one named instance and replacement serves same approved revision; not continuous availability. |
| Where would you add AI? | Later advisory security intelligence, not policy evaluation/authorization or autonomous mutation. |

## Grading rubric

| Area | Points |
|---|---:|
| Architecture and Gatekeeper/PDP/PEP explanation | 20 |
| API security, TLS and credential boundaries | 20 |
| Policy and revision release rationale | 20 |
| Actual per-replica and recovery evidence | 25 |
| Business value, fail-closed behavior and future handoff | 15 |

Passing target 80/100, all mandatory live checks and instructor review. Correct and reassess any claim that OPA itself intercepts the legacy backend routes, a token equals a kingdom role, ClusterIP equals network isolation, a 200 response necessarily means allow, or synthetic local fixtures prove live deployment.
