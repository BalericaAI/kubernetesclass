# Local validation status

The authoring environment uses the same pinned Python test environment as Gate07. Local tests exercise real P-384 keys, CSR signatures, distinct SHA256 SPKIs, atomic symlink activation and file mode, key mismatch/reuse rejection, simulated exact signing ACL and signed certificates, signed CRL verification, revoked/expired/stale/malformed and unavailable revocation status, manifest isolation and actual local upstream TLS and official MCP SDK with fixture OAuth tokens and mocked CRL/PDP. The latter simulates the trusted gateway's forwarded public-leaf headers, not a running NGINX gateway.

Real OpenBao, GKE, NGINX, Keycloak, OPA runtime and the full elapsed five-minute schedule were not accessible in the authoring environment. The actual seven-minute issuer role/ACL specification, real rotation Jobs, real mTLS edge handshakes, CRL revocation and network isolation must be validated with README walkthrough and independent live validator. No live evidence produced; no Jira story marked complete.

## Authoring checks

- Four local unit/integration tests: PASS.
- Python and JSON syntax, Bash syntax in walkthrough code blocks, operator CLI help: PASS.
- Dependency consistency (`pip check`): PASS.
- Full Gate08 live evidence correlation relies on real issuer records and cluster logs, and has not been exercised against a live cluster.
