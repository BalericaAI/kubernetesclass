path "pki-infra/sign/gate04-gateway" {
  capabilities = ["update"]
  required_parameters = ["csr", "common_name"]
  allowed_parameters = {
    "csr" = []
    "common_name" = ["mcp-gateway.p10-mcp-gateway.svc.cluster.local"]
  }
}
