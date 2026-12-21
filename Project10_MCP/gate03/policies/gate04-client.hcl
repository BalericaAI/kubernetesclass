path "pki-client/sign/gate04-client" {
  capabilities = ["update"]
  required_parameters = ["csr", "common_name"]
  allowed_parameters = {
    "csr" = []
    "common_name" = ["agent.p10-security-testing.svc.cluster.local"]
  }
}
