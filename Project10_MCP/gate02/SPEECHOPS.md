# Gate 02 — SpeechOPS

Explain the architecture in your own words. Answer in sixty seconds first,
then use the evidence to defend the answer. Do not memorize an AI response.

| Interview question | What a strong answer demonstrates |
|---|---|
| What is an MCP server? | Discoverable typed operations through a standard protocol; it is not the LLM. |
| Why not let the AI use the internal API directly? | A narrow tool interface fixes destinations and data contracts; future auth/policy decides whether a call is allowed. |
| Explain tools/list versus tools/call. | One discovers capabilities/schema; the other invokes a tool and may fail validation. Discovery does not convey authorization. |
| Why Falcon and Lindworm namespaces? | Separate workload/network boundaries, SAs, quotas and independent application state. A namespace alone cannot enforce network isolation. |
| What happens if the model offers an arbitrary URL? | Strict arguments reject extra fields before dispatch; fixed destination mapping prevents user-selected backends. |
| Does a valid JSON schema mean the request is authorized? | No. Validation establishes shape; identity and policy establish authority. Neither an LLM nor tool metadata can be the final authority. |
| Is the MCP service protected by mTLS? | Not yet. It is private plain HTTP with restricted paths. Future gateway enforces transport and identity. |
| How did you prove a negative test? | A successful request against the target, known DNS resolution, timed-out forbidden client, then a fresh successful health check. A timeout alone isn't proof. |
| How do you know a rejection never reached Falcon? | Correlate the unique request ID: MCP rejection present, no dispatch event, neither backend receipt. State counters also unchanged. |
| What if a backend times out during a write? | Outcome is uncertain; never blindly retry a non-idempotent operation. Audit/error, inspect receipt, later add idempotency keys. |
| Why use stateless HTTP and one replica? | Simplifies the MCP transport and lab verification; the backend simulation is volatile, not a scalable persistent service. |
| Why pin the SDK and image? | Reproducibility and deliberate patching; a pinned digest is not provenance, a scan or signature. |
| What do the logs show, and what don't they show? | Sanitized trace and decision metadata; no note contents, credentials or raw untrusted request. Hashes detect bytes changing, not authenticity. |
| Why no Gemini or Claude calls in this Gate? | Build and verify deterministic foundations first. A real protocol client gives reproducible evidence without model variability. |

## Whiteboard drill

Draw client -> MCP -> Falcon/Lindworm. Label namespaces, TCP 8080, default
denies, allowed test paths, blocked direct paths and trace correlation.
Explain how an authentication gateway will fit in without allowing clients
to bypass it. Explain why the deployment does not run kubectl for a restart.

## Interview-ready summary

"In a GKE project I implemented a private MCP server exposing five typed
simulated operations. I separated two backends into restricted namespaces,
used digest-pinned non-root workloads and default-deny network policies,
then tested the actual MCP discovery and invocation protocol. I demonstrated
invalid inputs and blocked direct access with positive/negative probes,
and correlated each request across MCP and the receiving application.
I did not confuse network reachability or Pydantic validation with
authorization; authentication and deterministic policy are later layers."

Replace this example with your actual experience and observed results.
