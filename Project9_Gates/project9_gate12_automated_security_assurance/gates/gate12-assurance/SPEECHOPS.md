# Gate 12 — final SpeechOPS

## 90-second executive briefing

I designed and verified a Kubernetes authorization architecture using Kong, OPA and a Python policy enforcement point. Kong authenticates the consumer; OPA evaluates deterministic data-driven policy; the PEP enforces the result and routes only approved operations. Kubernetes NetworkPolicies restrict direct paths around that architecture. A separate read-only observer uses validated structured telemetry and independent backend receipts to reconstruct traces. I built a final checker which executes positive and negative behavior tests, detects drift against approved identities and policy versions, checks isolation and demonstrates the observer recovering with its evidence intact. CI runs the local regression suite without cloud credentials. Mandatory failure or incomplete evidence blocks completion. The AI analyst is optional and cannot grant access, change policy or overrule the deterministic tests.

## Interview questions

| Question | Strong answer |
|---|---|
| How do you know a policy works, not just exists? | Test actual traffic with positive and negative controls; verify CNI, exact policy inventory and observed status. |
| What is the difference between authN, authZ and enforcement? | Kong identity, OPA decision, PEP enforcement, backend execution. |
| Why does a 403 alone not prove prevention? | Correlate trace with PEP and independent backend logs; account for incomplete collection. |
| What happens to an operation if PDP fails? | Scoped PEP fails closed; prior Gate 08 503/recovery evidence and current local malformed-response tests; no automatic mutation retry. |
| Why can't the AI grant an exception? | Independent deterministic authority and least privilege; advisory only. |
| What is FAIL vs INCONCLUSIVE? | A contradicted expectation vs insufficient proof. Both block sign-off. |
| What happens if an additional policy is applied? | NetworkPolicy allows are additive; verify inventory and behavior, don't just trust default deny. |
| What does your pipeline prove? | Offline source/code/policy regression only; live authorized/operator-run stages separately validate environment. |
| What does the SHA-256 manifest prove? | Integrity relative to trusted digest, not signature, identity of author or immutability. |
| What does recovery prove? | Observer replacement with same PVC/store and retained evidence; not HA or backup restoration. |
| What business outcome can you explain? | Repeatable evidence, reduced ambiguity/triage and change risk, handoff to auditors and security teams. |

## Five-minute demo

1. Architecture and trust boundaries: point to each decision/enforcement/observation plane.
2. Walk through a 200 and a 403 case with trace IDs, decision and independent receipt evidence.
3. Show spoof, direct mTLS and one blocked CNI case alongside an allowed control.
4. Show phase result, failed/inconclusive example and final digest verification; explain why historical and live tests differ.
5. Show new observer Pod UID, same store/PVC and retained hashes; describe the limitations and human sign-off.

## Rubric (100 points)

- 25 architecture, identity and policy authority.
- 25 live behavior, bypass and independent receipts.
- 20 reproducible checks, evidence provenance/hashes and report semantics.
- 15 failure handling, restoration, security boundaries and limitations.
- 15 business relevance, clarity and practical next steps.

Target ≥80/100 **without critical misconceptions**. A student who claims AI makes authorization decisions, a 403 proves absolute non-execution, a timeout alone always proves isolation, a skipped test passed, a hash is a signature, historical tests are current, or one PVC proves HA must correct that misconception before final sign-off.
