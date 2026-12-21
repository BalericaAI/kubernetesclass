# Claude Code — questions during deployment

Use separate source-only workspace (no operator credentials). Student explains before using assistant.

1. "Trace the signed access token from Keycloak to MCP. Identify where TLS authentication ends and validation begins. Which headers are client-supplied? Which are gateway derived?"
2. "Review JWT verification for algorithm confusion, kid-based key lookup, issuer and audience validation. Can a token specify a remote JWKS URL? Explain why not."
3. "Compare p10-agent, p10-other and p10-enroll. Why is a valid token from the second actor rejected with the first certificate? What makes audience isolation valuable?"
4. "Given a hypothetical 401 after 45 seconds, design troubleshooting without bypassing exp or clock verification. How would you handle a 403 mismatch?"
5. "Review NetworkPolicy and service-account token settings. Identify whether the probe sees the gateway upstream private key, or the MCP server receives client secrets."
6. "Explain why this is not RFC8705 proof-of-possession. Propose a separate future design using actual certificate-bound tokens and verification of cnf against the TLS client."
7. "Propose the typed fields a future Guardian agent would consume from oauth_decision, without ever ingesting bearer tokens or changing deterministic policy."

Do not run cloud commands or edit without approval. Write short notes explaining rejected AI suggestions and conclusions, then oral review.
