# Gate05 — SpeechOPS

## 60-second recruiter explanation

"In my GKE project I secured an MCP service using two independent TLS 1.3 mutual-authentication sessions. An AI client authenticates to NGINX, then NGINX uses a separate certificate to independently authenticate to MCP. The gateway verifies the upstream DNS SAN and CA, overwrites client-controlled identity headers and generates a trace ID. MCP verifies the actual peer certificate fingerprint and validates forwarded data with Pydantic. Default-deny NetworkPolicies permit only expected namespaces, pods and ports. I proved legitimate traffic and bypass denials with actual MCP SDK calls and correlated audit receipts. My next stage adds tool-level authorization and automated rotation."

## Questions and expected answer

1. Why upstream mTLS? TLS terminates at the gateway; second hop needs its own assurance.
2. Why four keys? Distinct principals/EKUs, separate compromise boundaries. Fifth key deliberately unenrolled.
3. What is SNI? Intended server name during handshake; not authentication alone. Verify cert chain and hostname.
4. Why not trust identity headers? Caller controls HTTP headers. Gateway overwrites; MCP checks actual TLS peer first.
5. Why does same CA/SAN fail? Valid PKI does not equal enrolled gateway. Exact leaf fingerprint is required.
6. NetworkPolicy vs TLS? L3/L4 segmentation vs encrypted/authenticated transport. Neither grants tool permission.
7. How prove working? Actual Job/negative outcomes, exact policy inventory, four joined receipts and two peer denials.
8. Is five-minute rotation enough? No, fresh keys and short exposure don't fix compromised issuers or runtime identity. Need monitored authenticated enrollment and revocation.
9. End-to-end encryption? Two sessions with termination at trusted gateway; backend simulation remains HTTP.
10. EKS? K8s architecture portable if CNI enforces policies; adjust registry, identity, Terraform/DNS and provider adapter. Vertex Gemini active here, Bedrock Claude optional.

## Demonstration (5 minutes)

Show Service port change and exact TLS policies, three Job results, same-profile denial, trace a Falcon request from NGINX ID to MCP receipt ID to backend, explain error handling and remaining authorization controls. Suggested grading: 2 points per question; 16/20 plus successful independent demo. No secret disclosure.
