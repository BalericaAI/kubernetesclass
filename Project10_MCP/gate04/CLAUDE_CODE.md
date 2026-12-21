# Claude Code review — Gate 04

Use `claude --permission-mode plan`. Only provide the source and sanitized
status. Never provide root/private leaf keys, tokens, unseal shares,
kubeconfig, Secret values, protected directory contents or raw audit logs.
Claude Code is not a runtime identity, CA or authorization service.

1. "Trace a verified client request from TLS handshake to NGINX map to
   private MCP endpoint. Explain the exact distinction between TLS
   authentication, bootstrap serial binding and application authorization."
2. "Review nginx.conf.template for TLS downgrade, improper SAN/issuer
   assumptions, spoofed headers, request size, timeouts and retries.
   Identify what can still be bypassed by a privileged cluster admin."
3. "Review Gate04 private workloads and policies. Show allowed and denied
   paths; explain 443→8443, nonroot, read-only root, fsGroup and why the
   TCP health check isn't evidence of trusted mTLS."
4. "Review the expired-client test. Explain why a random invalid cert,
   changing the clock, curl -k, or an arbitrary 403 would not prove
   expiration is enforced."
5. "Trace the validator's case ID and gateway request ID into the audit
   record and MCP receipts. Explain what cannot be proven for a handshake
   that fails before HTTP. Propose an appropriate operational alert."
6. "Why does the proxy preserve MCP-Protocol-Version, Accept and Content-Type
   but strip identity and Authorization headers? What must change in
   Gate05 and Gateway OAuth later?"
7. "Propose a threat model for leaked client key, expired server leaf,
   stolen issuing token and network policy drift. Explain how Gate08
   should prove genuinely fresh SPKI, bounded sessions and safe recovery."

Students must review proposed changes/commands before execution. Never
authorize Claude Code to remove the deny policy, expose the service,
ignore TLS verification, access credentials, create an unbounded cert,
or modify evidence to pass checks.
