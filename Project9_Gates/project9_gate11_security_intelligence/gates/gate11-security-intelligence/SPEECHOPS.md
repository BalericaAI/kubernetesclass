# Gate 11 — SpeechOPS

## Interview briefing (90 seconds)

Our system separated identity verification, authorization and execution. At Gate 11 I introduced a separate security-observation plane to answer what actually happened. The collector uses a dedicated, narrowly scoped Kubernetes ServiceAccount to retrieve structured logs from the enforcement point and both application Pods. Strict Pydantic contracts validate and normalize these events. SQLite persists deduplicated observations with SHA-256 hashes. We correlate by trace ID, approved policy revision, decision, execution outcome and independent backend receipt. A denied request should not have a receipt. Missing evidence is a visibility issue, not evidence of no incident. We tested known permitted and denied operations through Kong, then replaced the observer Pod and established evidence persistence. Previously accepted network/outage evidence and synthetic scenarios are labeled, never represented as current attacks. An optional LangGraph/Vertex workflow suggests what a human should investigate; the model cannot authorize, remediate or change policy.

## Interview questions

| Question | What the student should explain |
|---|---|
| Why not just use an LLM to examine all logs? | Reliable machine checks are deterministic; only validated, minimized summaries go to optional AI. |
| What is the difference between decision, execution and receipt? | Policy authority, PEP dispatch/outcome, independent backend proof. |
| How do you prove a deny was enforced? | Controlled trace, explicit deny, no correlated receipt in the observed scope; collection gaps prevent absolute conclusions. |
| Why can't the observer change a policy? | Dedicated SA, exact named-pod GET/log permissions, no mutation or agent tools. |
| Why not authorize the observer using its own AI judgment? | Separation of duties, deterministic authority remains OPA/PEP. |
| Why distinguish three origins? | Historical proof says what happened then, synthetic examples teach, live signals describe current scope. |
| What if a log disappears or Pod restarts? | Degrade collection, investigate, reapprove scope, retain evidence. |
| Is SHA-256 a signature? | No; integrity relative to trusted checksum, not authenticity or immutability. |
| Why one replica and a PVC? | One writer for bounded SQLite; replacement persistence, not HA. |
| How could a business scale this? | Structured log pipeline, durable queue, independent append-only storage, horizontally scalable stateless consumers, partition/dedup, access and retention controls; advisory remains separate. |
| What does a CISO gain? | Verifiable control behavior, prioritized investigations, reviewable evidence rather than uncertain AI claims. |

## Live demonstration (3 minutes)

1. Show the dedicated Role rules and why pods/log differs from Pod mutation.
2. Select a 200 trace and show the matched independent receipt; select a 403 trace and compare.
3. Show historical and synthetic provenance separately.
4. Show previous/live and final Pod UID, PVC/store ID and record hashes.
5. Describe a missing receipt, a stale collector, and the appropriate human response.

## Rubric

- 25: architecture, trust and authority boundaries.
- 25: evidence provenance, trace reconstruction and correlation.
- 20: RBAC, credential protection, non-execution design.
- 15: recovery, capacity and evidence integrity limitations.
- 15: business value and clear incident briefing.

Pass at 80/100, with no critical misconception. Automatic failure pending reassessment if the student claims an LLM authorizes requests, a hash is immutable evidence, a synthetic exercise proves a live attack, empty telemetry proves safety, or one PVC proves high availability. Instructor records the score and signoff.
