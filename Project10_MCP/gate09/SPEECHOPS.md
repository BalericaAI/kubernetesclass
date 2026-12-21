# Gate09 SpeechOPS

## 30-second recruiter answer
"I designed and verified network isolation for a GKE MCP security platform. Default-deny NetworkPolicies restrict communication by namespace, workload labels and ports. I tested real Service and Pod IP paths from ten independent workload profiles. Only the inference workload accesses the approved Vertex route and metadata identity. I proved agent RBAC denies secret reads and workload/policy mutation, exercised admission controls using server dry-run, and verified gateway rate limits and timeouts without weakening mTLS, OAuth or OPA."

## 90-second engineer answer
"Network reachability is not authorization. The agent can reach NGINX, Keycloak and the PKI signer, but not MCP or the backend directly. NGINX authenticates the certificate and sends requests upstream through separate mTLS; MCP verifies the gateway peer, certificate identity and signed CRL, then authenticates OAuth and obtains OPA's deterministic tool/resource decision. We preserve that chain while hardening network policy. Our credential-free probes share the operational policy labels but use tokenless assessment SAs and an unsatisfied readiness gate; their Services never select a ready probe. We compare actual two-round Service and Pod-IP results with a fixed matrix. The Vertex-only workload uses WIF and a restricted API VIP, not a service account key. The reviewer independently checks effective RBAC with service-account groups, PSS, quotas, limits, NGINX limit rejection, real backend receipts and all negative outcomes. A denial observed at layer four doesn't prove app-layer authorization; we test both. We refresh short-lived transport credentials without relaxing TLS. PASS is traceable, not inferred from kubectl apply."

| Interview question | Required explanation |
|---|---|
| Why default deny? | Every new permitted flow needs justification; additive policies must be inventoried. |
| Why inspect Pod IP as well as Service? | A compromised caller may bypass service DNS; enforce target workload and port. |
| Why test actual CNI? | A YAML object is declarative; plugin enforcement is what changes packet behavior. |
| What is a 403 versus 429? | 403 denies authorization/identity; 429 throttles otherwise accepted request rate. |
| What about timeout vs refusal? | Timeout with positive controls is compatible with a policy drop; refusal or missing endpoint is not evidence of denied network routing. |
| Why can't a Vertex agent use the PKI route? | That identity's network profile only permits DNS, metadata and approved API VIP. Different SAs and policies minimize blast radius. |
| Is a Kubernetes label an identity? | Not cryptographic identity; only trusted deployment controllers/operators may set labels. Enforce identity separately via mTLS/OAuth. |
| What does RBAC not control? | Not network paths; a mounted Secret or overprivileged workload identity must be separately governed. |
| Why deny pod create and exec? | Either could be abused to mount another workload's credentials or execute in its security context. |
| LimitRange vs ResourceQuota? | Per-container bounds versus namespace aggregate; both admission controls, not cloud budget guarantees. |
| Why rate-limit by stable identity? | Changing key serial/IP must not reset the client budget; single gateway limit is not distributed. |
| Why no direct Internet egress? | Prevent unapproved destinations; API VIP and DNS are limited but not full application/domain-layer prevention. |
| Can NGINX prevent all DDoS? | No. HTTP rate limits don't solve volumetric or TLS-handshake attacks; edge network protections needed. |
| Why use deterministic checks instead of Gemini? | Security acceptance must be reproducible and testable; the model may explain results but not grant access. |
| Is this FedRAMP proof? | It is lab control evidence, not a certification or comprehensive audit. |

Demo: show matrix select rows, actual timeout vs connect, one sanitized RBAC deny, positive/negative dry-run, one 429 correlated with no backend receipt, one approved own-kingdom receipt. Explain why PSS prevents privileged Pod even if operator can create normal Pod. Do not disclose Secret values or unsanitized audit data.
