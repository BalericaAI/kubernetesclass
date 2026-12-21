# Project 10 Gate 03 — Jira tracking

Parent Epic KONG-58. Stories created; remain open until actual student
deployment, live evidence, custody review and instructor acceptance.

| Story | Work package | Acceptance evidence |
|---|---|---|
| KONG-80 | Offline root ceremony and bootstrap TLS | Public fingerprints, fixed listener chain, documented offline custody |
| KONG-81 | Deploy private persistent OpenBao | Private TLS1.3 service, restricted Pod, Raft PVC, version/audit |
| KONG-82 | Separate client/infrastructure issuing authorities | Two distinct internal intermediate keys, pathLen=0, signing roots offline |
| KONG-83 | Bound CSR roles and enrollment policies | Exact fixed names and separate EKU, bounded profiles, short-lived scoped tokens |
| KONG-84 | Prove positive and negative PKI behavior | Actual signed certs, negative issuance requests, TLS1.3 acceptance and rejection |
| KONG-85 | Independent validation and SpeechOPS | JSON/SHA256 evidence, Claude Code review, instructor demonstration, cleanup |

No credentials, private key, unseal share, unredacted audit or full Secret
in Jira. Use public serial/fingerprint and sanitized evidence only.
