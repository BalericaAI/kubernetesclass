# Gate03 assistant rules

- Plan/review mode only by default. Never access private paths or secret
  material, run cluster/CA CLI or cloud/registry commands, or send keys
  to a model. Ask operator for approval before changes.
- Never generate or upload a root key to Kubernetes; do not mount a root
  token or unseal shares. Distinguish application and bootstrap trust roots.
- Keep Gate02 workload paths unchanged, retain default-deny boundaries.
- Never disable TLS verification or bootstrap via plaintext dev mode.
- Preserve exact SANs, EKUs, name constraints, typed profiles and bounded TTL.
- No model in issuance or authorization path; no Vertex/Bedrock/LangGraph
  at this Gate. Never claim local tests are live OpenBao acceptance.
