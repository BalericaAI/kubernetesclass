# Gate11 — SpeechOPS

## 30-second recruiter answer

"I built a read-only agentic security intelligence workflow on GKE. Five specialist agents analyze typed security evidence with Vertex Gemini. CrewAI assigns their tasks; LangGraph owns durable state, recovery and human review; Pydantic validates evidence and outputs. OPA and the existing security controls enforce authority. A model outage or malicious result cannot permit an unauthorized operation. I correlate evidence and produce an actionable, human-reviewed report."

Only describe actual deployment in past tense after live validation.

## 90-second engineer answer

"Gate10 produced actual historical security assessment evidence. Gate11 verifies its source hash and config, the predecessor chain, test scope and receipt counts independent of the model. It projects only typed aggregate facts. Certificate, Gateway and MCP specialists perform first-stage analysis; Risk and Compliance prioritizes, and Remediation Advisor selects approved next steps. CrewAI does explicit bounded task assignment, not a competing state machine. LangGraph saves checkpoints on a private PVC and interrupts before advisory acknowledgement. Each model slot is reserved before invocation; ambiguously interrupted slots cannot be retried automatically. Pydantic rejects unknown codes, citations and execution fields. Severity is computed separately. GKE WIF and Gate09 egress restrict the runtime to approved Vertex inference; it has no OPA write, MCP tool route or secret mounts. The alternative AWS adapter is explicit, never a fallback. We can demonstrate mock, live, and reviewer evidence separately."

| Interview question | Answer |
|---|---|
| Why not give the LLM kubectl? | Analysis should not create execution authority. Use a separate governed execution path. |
| Does PASS mean no security risk? | Historical bounded test passed; residual risk remains. |
| Why CrewAI and LangGraph? | CrewAI assigns specialists; LangGraph owns workflow lifecycle and checkpoints. |
| Why Pydantic? | Reject malformed, unexpected, cross-scope input/output before processing. |
| Why a model if deterministic rules exist? | Ranking and contextual advice; measured facts and authority remain deterministic. |
| What if prompt injection succeeds? | No tools, execution fields or arbitrary outputs; only allowlisted choices and citations. |
| What if Vertex is unavailable? | DEGRADED; no cloud fallback and no authority. |
| Why reserve before inference? | Bound cost and prevent duplicate calls after ambiguous interruption; not exactly-once billing. |
| Can you use a SQLite PVC with HPA? | Not this single-writer lab; use reviewed distributed checkpoint store/idempotency for scaling. |
| Is WIF the same as RBAC? | Cloud IAM authorizes model inference; Kubernetes RBAC separately governs cluster API. |
| Why no actual Jira send? | Separate human-reviewed handoff; a later approved execution connector requires dedicated auth. |
| Is this FedRAMP certification? | No; evidence supports control assessment, not certification. |

Demo: show the mock critical anomaly, five specialists, paused review; reopen checkpoint and acknowledge, show unchanged five calls; show a degraded run; show real Vertex report only after completed GKE lab; name one remaining risk.
