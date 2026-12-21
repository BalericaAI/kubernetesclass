# Gate04 Jira stories

Parent Epic KONG-59. Stories created; remain open for live acceptance.

| Story | Work package | Acceptance |
|---|---|---|
| KONG-86 | Bind Gate03 certificate profiles and trust | Distinct fresh leaves + genuinely expired trusted fixture; exact profiles and fingerprint |
| KONG-87 | Private hardened NGINX deployment | Version/digest, 443→8443 ClusterIP, nonroot, TLS1.3, mandatory cert, structured logging |
| KONG-88 | Narrow gateway/MCP paths | Default denies, approved probe path, direct MCP and unapproved gateway path blocked |
| KONG-89 | Positive and negative mTLS | Actual SDK and all certificate/protocol/host/forgery tests |
| KONG-90 | Independent acceptance and audit | JSON/SHA256, exact runtime/manifests, no upstream for rejects, four MCP receipt chains |
| KONG-91 | SpeechOPS, Claude Code, promotion | Defend design, inspect evidence, remove temporary test credentials/access |

Use sanitized statuses/IDs only, no keys, tokens, unseal shares, raw Secret
values, kubeconfig or unredacted logs. Do not mark complete on generation.
