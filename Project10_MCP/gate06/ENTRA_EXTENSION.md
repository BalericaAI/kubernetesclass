# Optional Entra ID identity federation (design extension only)

Keycloak is the active issuer. No Entra credentials or subscription needed for Gate06. For a company using Microsoft Entra ID, configure a separate registered API (runtime resource), separate enrollment resource and dedicated workload app/service principal. Prefer workload identity federation or managed identity instead of a long-lived client secret; obtain approval for application roles and admin consent.

Implement a separate reviewed adapter, explicit issuer profile, tenant-specific v2 metadata/keys and expected audience. Do not let the token choose the tenant or issuer URL. Use Entra v2 claim contract: validate exact tenant issuer and tid, audience for registered API, expiry/nbf, signing algorithm/key, authorized application azp and immutable tenant-specific oid; use explicit app role from roles for machine-to-machine access. For delegated user tokens separately validate subject and scp; do not treat roles and scp as interchangeable or accept tokens for Graph. A pairwise sub can differ across apps; document stable identity mapping accordingly. Map exact approved (tenant, service-principal oid, client app id) to CA-verified SAN. Require app-only contract and appropriate role, separate audience for enrollment. Never reuse a Keycloak claim parser blindly. Do not claim certificate-bound token support without actual binding enforcement.

Use fixed approved egress for issuer JWKS/token services; protect against SSRF/redirects and cache/refresh safely. Preserve upstream mTLS; never allow a second issuer by accepting arbitrary issuers.

Acceptance for optional branch: real Entra-issued token accepted; actual wrong tenant/audience/role/application/subject token denied; expiry and mismatched cert denied; approved directory and sanitized traces; no broad internet egress or secrets. Not implemented/live-tested in this package.

References: https://learn.microsoft.com/entra/identity-platform/access-tokens and https://learn.microsoft.com/entra/identity-platform/access-token-claims-reference
