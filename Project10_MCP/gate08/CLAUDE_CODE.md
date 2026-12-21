# Gate08 — Claude Code exercises

Use an isolated credential-free copy of source from Gates 02–08, with no cloud credentials or live evidence. Run `claude --permission-mode plan`. Do not run the deployment, issuance, fault or retirement scripts with Claude. The student must understand and explain each proposed patch.

1. "Trace how a new P-384 key becomes a CSR, a signed cert and an active certificate/key pair. Identify the point that proves the key actually changed."
2. "Review atomic activation. What happens if CSR signing, validation, private-file creation, or TLS-context loading fails? Suggest a negative unit test in an isolated temp directory."
3. "Explain why exact stable SAN mapping replaces the previous static edge fingerprint pin, and how restricted AppRoles, native upstream TLS, OAuth and OPA prevent spoofed headers and permissions."
4. "Review the signed CRL checks. Show how expired, revoked, malformed and unavailable status are distinguished. Do not introduce fail-open behavior."
5. "Use the test oracle to explain the nine distinct SPKI values and exact dispatch inventory. Why can't fabricated JSON or a changed certificate alone prove a fresh TLS handshake?"
6. "Propose a production extension for gateway server and upstream client keys, MCP server and PDP client keys, issuer/OPA server rotation, staged trust overlap, readiness and request draining, HA, bounded retries and workload identity. Keep the current lab source unchanged until instructor review."

Stretch: students write a unit test introducing a reused public key with a newly issued serial. The controller must reject. Propose a separate production policy for revocation freshness and CRL/OCSP availability. Do not edit the original five-minute timing or expected Gate08 live evidence to manufacture a pass.
