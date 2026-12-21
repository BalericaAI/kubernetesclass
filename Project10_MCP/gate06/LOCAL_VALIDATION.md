# Local validation — 2026-12-20

Executed four unittest tests in Python 3.12 with MCP 1.30.0, Uvicorn 0.52.1, PyJWT 2.13.0, Pydantic 2.13.4, cryptography 50.0.0 and httpx 0.28.1.

```bash
python -m unittest discover -s tests -v
```

Result: **4 tests PASSED**, including 18 JWT rejection subcases.

- test_claim_contracts: real RSA signatures and independent issuer key fixture; accepts matching enrolled pair and correctly rejects wrong issuer, audience, multiple audiences, expiry, future iat/nbf, missing scope, mapped other actor, unknown subject/client, forged signature, unknown kid, token-selected URL/algorithm, ID token, unsupported cnf, excess lifetime and malformed JWT. Enrollment audience token is valid for its own audience only.
- test_real_tls_sdk_and_oauth_denials: real native TLS1.3 connection, gateway upstream certificate pin, actual MCP SDK initialize/list/call, local synthetic backend ASGI transport; matches two tool receipt IDs. Missing bearer, wrong audience, mismatched actor, unapproved gateway peer denied. No bearer in captured structured logs.
- test_realm_and_manifests: random credential/subject design and scoped role/realm settings; manifests retain dual mTLS, explicit Authorization allowlist, separate ingress/egress and no private keys/credential values.
- test_evidence_correlation_and_tamper: synthetic fixture for four authenticated receipt chains and eight denials; altered identity evidence fails.

Python compilation and shell snippet syntax checked. Local issuer uses disposable generated RSA key and signed JWTs, **not a running Keycloak**. No Keycloak import, live OpenBao signing, actual NGINX syntax/runtime, GKE deployment, network enforcement or Entra branch tested locally. Live Jobs must obtain actual Keycloak tokens, including real expiry/missing scope/mismatched certificate, and cross-correlate actual logs before PASS. No real credentials or generated PASS report shipped.
