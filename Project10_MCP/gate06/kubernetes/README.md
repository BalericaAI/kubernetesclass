# Rendered Kubernetes groups

00-config: public trust and enrollment mapping, NGINX and MCP/probe source.
01-issuer-policies: permanent MCP egress to Keycloak and matching ingress.
02-keycloak: private HTTPS single-replica lab issuer (read-only cert/realm mounts, explicit writable root, ephemeral storage).
03-mcp and 04-gateway: updated dual mTLS path with JWT validation; original immutable selectors retained.
05-probe-policy: temporary exact test pod ingress/egress to issuer/gateway.
06-exercise and 07-after: real issuer and SDK test Jobs.
Create credential Secrets separately per main README. No plaintext fallback, no public service, no direct negative-bypass rule.
