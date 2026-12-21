# Generated manifests

- 00-config.json: four public/config-only ConfigMaps, including rendered
  nginx.conf and public CA/leaf certs. No private keys.
- 01-policies.json: five exact policy exceptions over Gate01 denies.
- 02-gateway.json: hardened single-replica Deployment and ClusterIP Service.
- 03-exercise.json: actual MCP/TLS negative test Job using Gate02 image.
- 04-denied.json: unapproved-for-ingress network probe (no secrets).
- 05-after.json: final trusted TLS and real MCP proof Job.

Three TLS leaf Secrets are created manually from the checked Gate03
profiles; no Secret YAML or generated private keys in source. NGINX
binds unprivileged 8443, Service maps 443. TCP readiness is not cert
validation. Keep existing Gate03 CA private; runtime gateway doesn't
connect to OpenBao in this Gate. Gate05 will add the second TLS hop.
