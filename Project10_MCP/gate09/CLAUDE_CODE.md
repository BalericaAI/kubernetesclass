# Claude Code exercise guide

Before starting, use a source-only copy of Gate09 plus prior gate source dependencies; move real configs, keys, evidence and credentials outside the coding workspace. Use plan mode. Review .claude/settings.json. These tool restrictions are not a security boundary. Run operator commands manually in a separate reviewed shell.

1. "Explain how ALLOW, TARGETS and policy_sets differ. Can an extra allow policy invalidate this matrix? Trace the two independent policy directions."
2. "Identify why host networking, privileged containers, Pod mutation, exec and attaching can defeat a security boundary. Which checks protect them, and which limits remain?"
3. "Review job() and snapshot(). Why use an unsatisfied readiness gate? What happens if publishNotReadyAddresses becomes true?"
4. "Review matrix(). Make a local synthetic negative fixture: alter one denied connection to connected. Show that it cannot pass."
5. "Inspect the stable NGINX rate key. Explain what happens when a certificate serial changes. Identify which protections are scoped to HTTP and which are not."
6. "Review RBAC tests including service-account group membership and subresources. Explain why no-op dry runs prove admission, not absence of all historical violations."
7. "Identify the exact IAM metadata and API VIP paths. Explain distinction between ADC authentication and scope of cloud permissions. Do not run live cloud commands."
8. "Compare Gate08 and Gate09 certificate refresh. Explain why trusted CA/key material must not be modified to get a pass."
9. "Draw one proposed improvement to secure future agent-to-agent workflows with Pydantic and LangGraph without merging MCP and Vertex privileges."

Deliver a five-minute SpeechOPS demo in your own words. Claude Code may generate questions, tests or non-operational documentation; it must not invent evidence, alter cluster state, read secrets or authorize tools. Students must explain every test and code change.
