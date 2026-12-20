# Controlled Gate 04 policy release

Run using the Gate 04 walkthrough. The builder checks the exact approved OPA v1 CLI version and requires `opa check --strict` and both Rego test modules to pass. Each revision binds the reviewed business policy, OPA HTTP API authorization policy, bootstrap data, OPA version and SHA-256 digest of the generated decision client credential. The full revision is in release data and the immutable versioned ConfigMap name includes its first 24 hex digits. The raw client credential is never part of the policy release.

This first release is static, file-loaded, read-only and not an OPA remotely distributed bundle. No hot reload or HTTP admin writes. The local hash is integrity/binding evidence, not a signature or a substitute for reviewed RBAC. Gate 05 updates the canonical business authorization module through a deliberate, reviewed successor release; do not install both policy stages concurrently.
