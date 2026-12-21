# Claude Code exercises — student explains first

Use a separate source-only working copy without credentials. Use plan mode; do not give Claude cloud-admin tools.

1. **Architecture:** "Review tracked Gate05 source and Gate04 template. Explain each hop credential, SNI, chain/hostname check and whether any plaintext fallback exists. Do not modify or deploy."
2. **Peer identity:** "Trace identity from Uvicorn h11 actual transport to Pydantic and dispatcher. What prevents header spoofing and why is a same-profile cert rejected? Propose an additional local negative test."
3. **Segmentation:** "Compare namespace/pod selectors and ports. Explain the temporary direct negative path and why it must be removed. No broad policy."
4. **Troubleshooting:** "Given hypothetical NGINX 502, valid edge cert and invalid upstream hostname, propose deterministic diagnostic steps. Never disable verification or revert to HTTP."
5. **Interview mock:** Ask for SpeechOPS questions; answer independently, then explain rejected model suggestions and verified evidence in Jira.

Next gate thought experiment: how might LangGraph carry repeated denials through an incident state machine? What fields would Vertex Gemini analyze? Which security decisions must remain deterministic?
