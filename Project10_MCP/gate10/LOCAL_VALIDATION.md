# Local validation

Authoring validation:
- Actual Gate08 BoundMiddleware, JWT verifier, signed fixture certificate/CRL verification, actual PolicyDispatcher and Pydantic schemas, synthetic HTTP/PDP transport and in-process fictional backend: 29 cases PASS (2 authorized receipts; 27 no backend call).
- Four unittest tests PASS: exact threat/test traceability and fixture replay; forward-only name transformation (not code or policy rewrite); generated two probe specs with private per-identity mount and tokenless SA; synthetic live correlation accepts valid records and rejects a denied dispatch, missing receipt and unexpected TCP connection.
- Python syntax, JSON parsing, Bash walkthrough syntax and parser help passed. Existing authoring environment pip check passed.
- Authoring interpreter has MCP SDK 1.29.0, whereas the existing student image and requirements pin 1.30.0. The local suite deliberately does not start a native SDK server or test TLS negotiation; no dependency pin was relaxed. Use the unchanged pinned environment for actual student deployment.
- No live GKE/NGINX/Keycloak/OpenBao/OPA or model access was available. The renderer's full live state preflight, certificate refresh and actual cluster Job execution were not exercised. The correlation unit test uses synthetic records only. Run the fresh live assessment on the isolated student cluster; do not attach the local test report as live evidence.
- Jira stories remain open pending real acceptance.
