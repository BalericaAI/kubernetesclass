# Gate04 engineering rules

- Plan/review only; no live cloud, Kubernetes, CA or registry changes
  without explicit human approval. Never read private files/credentials.
- TLS1.3 mandatory, verify clients and server hostname; never use -k,
  verify=False, optional_no_ca or public LoadBalancer.
- Fixed private route to Gate02 MCP; no caller-provided upstream URL,
  no forwarded caller identity/bearer header, no automatic retry.
- Preserve Gate01 default denies and Gate03 trust; no offline CA key,
  OpenBao operator token or unseal share in cluster.
- Only approved synthetic read-only probe calls. No real mutation.
- Distinguish local test certificates and TLS fixture testing from real
  NGINX/GKE evidence. Do not alter evidence or relax checks to get PASS.
- Gate05 will add independent upstream mTLS; Gate08 automated rekey.
