# SpeechOPS — oral defense and live demonstration

The student has 12–15 minutes. No AI-generated answer during the oral defense. Show a real, independently reviewed report. Explain in your own words; do not memorize a script and confuse interview vocabulary with understanding.

| Topic | Points | Expected understanding |
|---|---:|---|
| Architecture and trust boundaries | 15 | Draw agent → mTLS gateway → OAuth-bound MCP → OPA/DGC → Falcon/Lindworm. Explain that MCP is application-layer protocol and why gateway and MCP are separate. |
| PKI and rotation | 15 | Demonstrate distinct SPKI hashes, distinguish reissuing a certificate from new key material, validity vs revocation, controlled refresh and fail-closed PKI failure. |
| Access and network | 15 | Explain RBAC, WIF, NetworkPolicy enforcement, identity vs reachability, OPA default deny and rate/body controls. A timeout alone is not proof of a particular rule. |
| End-to-end evidence | 20 | Show positive and denied flow, IDs across gateway/policy/backend, exact count of receipts and why denied calls produce no dispatch. Distinguish HTTP 200 MCP error from semantic allow. |
| Agentic design | 15 | Explain Pydantic, CrewAI, LangGraph, real Vertex Gemini vs optional Claude Bedrock; model output not authority; outage, bounded inference and human review. |
| Assurance methodology | 15 | Hash-linked evidence, mock vs historical vs fresh, replay, drift, FAIL vs INCONCLUSIVE, scope/time and absent controls. |
| Business handoff | 5 | Explain why this reduces review effort and helps compliance; what remains for enterprise production; no certification claim. |

Target: 80/100 and no critical misconception. Critical misconceptions: trust unsigned AI to authorize; bypass mTLS/OPA or broaden IAM to get PASS; expose Secrets/raw bearer/key; claim mock is live; claim SHA256 is a digital signature or compliance certification; call FAIL/INCONCLUSIVE acceptable. Any critical misconception blocks sign-off regardless of score.

## Interview questions

**How do you prove that a denied call did not execute?**

I correlate a gateway request ID to the actual MCP authentication and policy decision, then check the independent backend receipt inventory. An expected denial must have no matching dispatch or backend receipt. I also run authorized calls before and after so no response is not mistaken for correct security enforcement.

**Why build a separate security validator instead of having an AI grade itself?**

An LLM is valuable for analysis and prioritization. It is not a reliable source of fact or permission. The validator uses specific expected observations, separate runtime records and deterministic comparisons. It reports incomplete evidence honestly and never gives execution authority.

**Does rotating a cert every five minutes mean you're secure?**

No. I must prove actual new keys are generated, the key remains private, the issuer is trusted, old credentials cannot pass after expiry or revocation, and applications fail closed during PKI failure. Key rotation is a control, not a proof of the whole system.

**Explain the business value.**

I give management reproducible evidence for a specific assessment window. The next shift can understand what passed, why it passed, what failed, and who must investigate. That shortens incident triage, makes deployment decisions more defensible, and supports audit preparation without pretending the lab is a certified product.

## Student creativity

Propose one new control (e.g., admission label ownership, inherited IAM review, external egress proxy, RAG document authorization or signed provenance). State threat, preventive control, one positive test, one negative test, recovery evidence, owner and residual risk. Implement as a separate reviewed extension, not a change to pass criteria in the middle of a run.
