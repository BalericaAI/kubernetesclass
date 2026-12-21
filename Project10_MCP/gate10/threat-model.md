# Threat model — Project 10 Gate 10

## What are we protecting?
- Falcon/Lindworm application data and action authority; each is a fictional separate tenant.
- Gateway and MCP trust, the PKI signing keys and per-agent client keys; OAuth enrollment, principal and token boundaries.
- Deterministic policy catalog and revision; private cluster networking and backend routes.
- Evidence and availability. Operators, developers, model-assisted agents and hostile inputs have different privileges.

## STRIDE in ordinary English

| Category | Question |
|---|---|
| S — Spoofing | Can someone pretend to be someone else? |
| T — Tampering | Can someone change the request, decision or data? |
| R — Repudiation | Can someone deny an action and can we trace it? |
| I — Information disclosure | Can someone access information they should not see? |
| D — Denial of service | Can the system be made unavailable? |
| E — Elevation of privilege | Can an ordinary identity obtain unauthorized authority? |

## OWASP mapping (explicitly pinned to the 2025 LLM list)
LLM01 Prompt Injection; LLM02 Sensitive Information Disclosure; LLM03 Supply Chain; LLM04 Data and Model Poisoning; LLM05 Improper Output Handling; LLM06 Excessive Agency; LLM07 System Prompt Leakage; LLM08 Vector and Embedding Weaknesses; LLM09 Misinformation; LLM10 Unbounded Consumption. A mapped risk may be deferred or only partially covered; mapping does not establish conformance.

## Traceability (canonical machine-readable register: config/threats.json)

| ID | STRIDE | OWASP | Boundary and threat | Control and owner | Tests / prior evidence | Residual | Priority |
|---|---|---|---|---|---|---|---|
| T01 | S,E | — | Agent → gateway → MCP: Impersonated trusted gateway or downgraded TLS | Native peer certificate pin; TLS1.3; exact upstream identity (PKI / platform) | F02; F03; F04; LIVE-TLS-SDK; Historical: Gate05 real upstream TLS | Trusted gateway compromise; fixture peer metadata is injected. | high |
| T02 | S,T | LLM05:2025 | Gateway → MCP: Spoofed identity, repeat header or Origin | Reconstruct forwarded context; validate exact signed client leaf (Platform) | F05; F06; F07; F08; LIVE-TLS-SDK | Trusted proxy configuration and Kubernetes operator must remain secured. | high |
| T03 | S,D | — | MCP → PKI: Revoked certificate or unavailable/stale/invalid CRL | Verify signed current CRL; fail closed (PKI) | F09; F10; F11; F12; Historical: Gate08 actual revocation/outage | Compromised issuing CA/root, revocation latency; PKI availability. | high |
| T04 | S,E | — | Client → identity → MCP: Missing, malformed, expired, wrong audience or mismatched identity token | Strict JWT signature and claim validation; certificate SAN binding (Identity) | F13; F14; F15; F16; F17; F18; LIVE-OAUTH; Historical: Gate06 OAuth negatives | Not RFC8705 token-to-leaf binding; same-identity bearer theft window. | high |
| T05 | E,I | LLM01:2025, LLM06:2025 | MCP → OPA → backend: Direct prompt-induced cross-kingdom read or excessive agency | Independent default-deny principal/tool/resource authorization (Policy) | F19; F21; LIVE-TLS-SDK | No live model attack test; legitimate own-kingdom misuse remains possible. | high |
| T06 | E,T | LLM01:2025, LLM06:2025 | Tool output → agent → MCP: Indirect prompt-induced cross-kingdom write | Treat model proposals as data; independent authorization (Policy / AI) | F20 | No actual retrieval or model response exercised; unsafe same-scope action needs approval. | high |
| T07 | T,E | LLM05:2025 | Tool request → MCP: Unsupported URL/destination, kingdom or tool (SSRF-shaped proposal) | Pydantic strict schema; fixed backend routes; no redirects (Application) | F22; F23; F24; LIVE-CNI; Historical: Gate09 egress | No genuine SSRF sink exercised; DNS/exfiltration and future URL tools need review. | high |
| T08 | T,D | LLM05:2025 | MCP → OPA: Malformed, stale, mismatched or offline PDP | Require matching revision, request ID and boolean; deny on failure (Policy) | F25; F26; F27; F28; Historical: Gate07 actual policy faults | OPA compromise or flawed policy; outage interrupts legitimate work. | high |
| T09 | R | — | MCP/backend → reviewer: Repudiation or false evidence of authorization | Correlate gateway, decision and backend receipt IDs, count exact dispatches (Audit) | F01; F29; LIVE-RECEIPTS | Logs/hashes are not independently signed or immutable. | high |
| T10 | E,I | — | Agent → direct backend / MCP: Direct Service or Pod-IP bypass | Default-deny CNI; exact private Services and endpoint inventory (Network) | LIVE-CNI; LIVE-EXPOSURE; Historical: Gate09 320 TCP observations | Node-local/host paths and future CNI policy changes. | high |
| T11 | D | LLM10:2025 | Gateway → services: Resource consumption / stall | Rate, body and idle limits; quotas; bounded jobs (Platform) | Historical: Gate09 actual rate/body/timeout | Not volumetric DDoS or global token budget; no new load test. | high |
| T12 | E,I | LLM02:2025, LLM07:2025 | Credentials → runtime logs / model: Secrets or system prompt disclosure | Strip bearer before tool, mount per-identity credentials; do not send secrets to model (Security / AI) | LIVE-EXPOSURE; Historical: Gate09 RBAC and admission; Deferred/partial | Model-specific leakage, secret-store and outbound DLP testing deferred. | high |
| T13 | T | LLM03:2025 | Build → deployed workload: Compromised dependency or image | Digest pin, source review, exact manifests (Supply chain) | LIVE-EXPOSURE; Historical: Gate09 image inventory; Deferred/partial | SBOM/signature, vulnerability and transitive dependency assurance not proven. | high |
| T14 | T | LLM04:2025, LLM08:2025 | RAG / embeddings → model: Poisoned source or cross-tenant embedding recall | Future tenant-separated provenance and retrieval authorization (AI) | Deferred/partial | No RAG deployed in this gate; test before enabling. | high |
| T15 | I | LLM09:2025 | Model → analyst: False remediation or hallucinated security conclusion | Future structured evidence citations and human approval; model never authorizes (AI / SOC) | Deferred/partial | Gemini/Claude quality and grounding not tested. | medium |

## Risk ownership and review

Proposed priority is a lab triage judgment, not a quantified CVSS score. Student rates likelihood and business impact for one changed deployment scenario; explain changed priorities. Residual risks require owner and instructor acceptance; unimplemented tests are not silently considered PASS. Re-run gates on changes to trust, tool schemas, identity, policy, routes, images, or audit path. No proof of universal prompt-injection resistance or production security.

## Primary references

- Microsoft STRIDE threat categories: https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats
- OWASP Top 10 for LLM Applications (pinned 2025 edition): https://genai.owasp.org/llm-top-10/
- MCP security best practices: https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices
