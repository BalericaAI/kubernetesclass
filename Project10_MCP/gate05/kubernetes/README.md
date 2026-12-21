# Kubernetes resources

Renderer generates JSON Lists consumable by kubectl.

- 00-config.json: public certs, NGINX TLS policy, MCP/probe code
- 01-permanent.json: two permanent scoped mTLS policy exceptions
- 02-mcp.json: upgraded private MCP Deployment/Service port 8443
- 03-gateway.json: gateway Deployment/Service port 443
- 04-client-policy.json: temporary allowed client gateway ingress/egress
- 05-exercise.json: SDK positive + spoofing + direct network denial
- 06-direct-policy.json: temporary narrowly scoped direct negative-test path
- 07-direct.json: negative TLS Job, no approved gateway private key
- 08-after.json: final SDK and direct network-denial Job after direct path removed

Follow main README for exact order and scoped Secret creation; no key in manifests.
