# Rendered Kubernetes manifests

Run scripts/render_gate08.py with guarded prior configs/evidence/public certs. JSON Lists are valid Kubernetes manifests. No private cert/key pairs or Secret data in generated resources.

| File | Purpose |
|---|---|
| 00-config.json | Immutable code/public trust ConfigMaps, separate tokenless service accounts |
| 01-paths.json | Permanent MCP→Bao egress and temporary worker egress/gateway/issuer ingress |
| 02-bao-ingress.json | Exact MCP+worker PKI ingress; scoped fault controller temporarily deletes/restores these |
| 03-keycloak.json | Refresh issuer TLS, preserve original realm |
| 04-opa.json | Refresh OPA TLS, preserve exact Gate07 Rego/catalog/trust |
| 05-mcp.json | Rotating-edge-aware PEP, separate upstream/PDP credentials |
| 06-gateway.json | Strict mTLS+protected forwarding of verified public client cert |
| 07-rotate.json | Two independent finite Jobs, 4 real key generations each |
| 08-recover.json | One new Falcon key and policy proof after issuer recovery |

Apply in order in README. Do not apply the whole generated directory. Each Job mounts only its own enrollment and OAuth Secret, no service account token, and private 16Mi memory-backed key storage. OpenBao signing keys never leave OpenBao. Client keys generated locally never leave the worker. Six infrastructure TLS Secrets created by authorized operator separately.
