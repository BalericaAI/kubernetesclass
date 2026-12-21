# Gate07 SpeechOPS

## 30-second recruiter answer

"I implemented deterministic authorization for an MCP gateway. Authentication uses two independent mutual TLS connections plus OAuth token verification. The MCP server validates the arguments and uses authenticated context to construct a Pydantic contract. It queries a separate private OPA service over mTLS. OPA evaluates explicit caller, tool and resource grants, and the MCP server enforces the result before dispatch. Requests are denied by default, including if OPA is down, and correlated audit records demonstrate that denied calls never enter the observed dispatch path."

## 90-second technical interview

"Falcon and Lindworm are private simulations. Both machine clients have valid certificates and tokens, but the Falcon caller cannot access Lindworm, and Lindworm's client cannot write. The only permitted mutation is a synthetic Falcon mission note. We evaluate every tool invocation, not merely tool discovery. The PEP owns enforcement, the PDP owns the rule decision. Pydantic rejects unexpected fields, and OPA receives no raw note contents or bearer token. The response must have a strict boolean, the matching request ID and expected catalog hash. We exercise 32 positive/negative combinations, a real policy outage, a malformed response and restored functionality. The validator correlates gateway, OAuth, policy and backend logs. Neither Gemini nor Claude decides access."

## Questions

| Interviewer asks | Student answer |
|---|---|
| Why isn't mTLS enough? | It authenticates peers and protects transport, not operation-level authorization. |
| Why isn't the OAuth scope enough? | It grants coarse invoke access; resource- and tool-level permissions still need evaluation. |
| Why not let Gemini decide? | Permission is an enforceable company policy; models are probabilistic, untrusted for that decision. |
| PEP vs PDP? | PEP enforces before calling; PDP evaluates policy and returns a decision. |
| OPA vs Gatekeeper? | OPA here evaluates application requests; Gatekeeper is an admission-policy integration for Kubernetes. |
| Why deny on outage? | No known valid current permission; accept availability impact instead of unauthorized actions. Production needs HA and a reviewed outage policy. |
| Is a discovered tool allowed? | No. Discovery is metadata; authorization happens at call time. |
| Why HTTP 200 on denied tool? | The MCP transport succeeded; the application tool result explicitly has isError=true. Wrong auth identity is different (HTTP 403 in this lab). |
| What could the catalog hash prove? | Consistency with the reviewed directory+grant data, not signature or evidence of every possible hidden event. |
| How would you extend? | Add a narrow grant with independent positive/negative test, reviewed rollout, evidence and rollback plan. No wildcard rules or AI-granted permissions. |

Practical demonstration: explain one denied cross-kingdom call and one allowed call with actual sanitized decision IDs and receipt. Then show where the OPA outage was observed and how recovery restored access. Never display credentials. Be able to write a basic Rego rule and a Pydantic model unaided.
