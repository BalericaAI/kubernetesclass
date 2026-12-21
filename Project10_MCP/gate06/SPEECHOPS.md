# Gate06 — SpeechOPS

## 60-second recruiter explanation

"In GKE I implemented workload authentication by combining two independently authenticated mTLS sessions with OAuth client credentials. Keycloak issues short-lived RS256 access tokens, and MCP checks the configured issuer, JWKS signature, exact API audience, time claims and scope. The application maps the verified subject and authorized client to a CA-verified certificate SAN after proving the actual gateway peer. I deliberately tested both valid credentials that belong to different identities and a valid token without a certificate. Neither could invoke tools. Every successful call and denial is correlated through gateway and MCP logs. I distinguish explicit certificate/token identity mapping from RFC 8705 certificate-bound proof-of-possession; the latter is not configured here."

## Questions

1. Why OAuth after mTLS? Certificate authenticates a workload connection; token supplies issuer-approved resource permissions and identity.
2. JWT vs OAuth vs OIDC? JWT is a representation; OAuth authorization framework; OIDC authentication/identity layer.
3. Who signs, who verifies? Keycloak private signing key; MCP fixed public JWKS; never trust token-selected URL or algorithm.
4. Issuer vs audience? Issuer says who made it; audience says who may accept it. Check both.
5. Why sub and azp? Stable subject and authorized client are independently checked against the preapproved SAN.
6. What if a valid token is issued to another client? Reject the mismatched pair even if signature, audience and scope are individually valid.
7. What is scope? Requested permission for a resource; this coarse scope is not a granular tool policy.
8. 401 vs 403? Missing/invalid access token vs valid but not allowed. Edge no-cert denial is separate.
9. Why separate enrollment audience? Enrollment credentials must not grant runtime tools.
10. Is this proof-of-possession? No cryptographic cnf binding. Token is bearer; require both mapped credentials but a compromised legitimate key/gateway risks replay.
11. How do you rotate keys? New TLS keys/certs and reviewed enrollment, controlled issuer keyset refresh; not simply ignoring expiry.
12. Why does production differ? Keycloak dev-file is disposable, persistent hardened HA issuer, revocation, monitoring, WIF, scoped policy and trusted enrollment needed.

Demonstration: show actual issuer/Gateway services, positive and negative Job outcomes, explain one denial and one gateway→OAuth→MCP→backend trace; no raw bearer or secret. Suggested passing score 20/24 plus successful demonstration.
