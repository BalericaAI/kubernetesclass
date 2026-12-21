# Gate07 — Claude Code learning exercises

Work in a separate credential-free source copy of Gates 02–07. Exclude all private/local state and evidence, use no cloud credentials. Start Claude Code in plan mode (`claude --permission-mode plan`); retain human review. Claude Code is a development assistant, not part of runtime policy.

1. "Trace a call from verified OAuth identity through PolicyInput, Rego, PDP response and Dispatcher. Identify all places an untrusted role or resource could enter. Do not modify or deploy."
2. "Explain why a valid token does not authorize Lindworm read access. Explain why default deny is outside the model."
3. "Find a specific malformed PDP response that could be accidentally accepted by non-strict Python. Draft a negative unit test for it."
4. "Review the exact NetworkPolicies and TLS API authorization on OPA. Identify the difference between a network peer, certificate subject and app identity. Do not weaken the boundary."
5. Student exercise: in separate source branch add **only** p10-other read mission in Lindworm. Ask Claude to propose tests. Student updates the independent matrix oracle deliberately, generates Rego fixtures, predicts changed counts (9 allow / 23 deny in matrix), runs Python and OPA tests. No live deployment without instructor review.
6. "What production changes are needed for signed policy bundles, revocation, HA and auditable changes?" Student must justify trade-offs.

The instructor-grade live validator is for the original lab; do not permanently change its expectations or mark original evidence valid after modifying grants. Never let Claude propose permissive fallback during fault injection. Manual deployment, credential issuance, validation and cleanup are explicitly separate from agent-assisted source review.
