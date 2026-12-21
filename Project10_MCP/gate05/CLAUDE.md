# Claude Code project instructions — Gate05

Use plan/read-only review mode with tracked source and generated test fixtures only.
Do not run kubectl, gcloud, Terraform, Docker, OpenBao, deployment, issuance or cleanup.
Never read private keys, local config, tokens, kubeconfig, actual evidence or private directories.
No verify=False, curl -k, disabled mTLS, blanket network exceptions, approved gateway key in probe, fabricated PASS or rollback to 8080.
Keep Vertex/Gemini distinct from deterministic security checks; optional Bedrock/Claude later.
Human authorizes changes and executes commands. Propose minimal source changes and regression tests.
The .claude/settings.json deny rules are defense in depth, not a complete sandbox; use a separate credential-free source-only environment.
