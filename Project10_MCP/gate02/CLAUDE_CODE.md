# Claude Code exercises — Gate 02

Use Claude Code as a review partner, not as another privileged component.
Start in plan mode: `claude --permission-mode plan`.
Review proposed changes and commands yourself; do not grant unrestricted
permissions. Never send cloud credentials, kubeconfig contents, live
business data, or secret values to a model; use synthetic data only.

## Before you deploy

1. "Trace tools/call through server.py, contracts.py, dispatcher.py and backend.py.
   Explain which lines enforce input shape and where authorization is still absent."
2. "Review the rendered policies, draw a matrix of allowed and denied paths.
   Identify how a pod label is used, and explain why it's not a signed identity."
3. "Identify trust boundaries and error paths, including backend timeout after
   commit, DNS failure, an arbitrary URL, malformed JSON, and an oversized note.
   Do not make changes or run commands; propose a test for each."
4. "Review the Dockerfile and lock. Distinguish a pinned digest from trusted
   provenance. Explain how image pulls differ from pod network egress."
5. "Explain the purpose of each Pydantic validation step and design one more
   safe read-only synthetic tool. Do not implement it until I approve."

## After deployment

6. Paste only sanitized probe status (not raw logs or config): "Help me interpret
   this PASS/FAIL/INCONCLUSIVE. List minimal safe observations and hypotheses."
7. "Explain how a forged or missing receipt would affect the validator. What
   does a SHA-256 evidence sidecar prove and not prove?"

The student must review generated output with their own eyes, run the actual
commands using the approved context, and defend choices in SpeechOPS.

Do not ask Claude Code to apply resources, remove policies, use a public proxy,
mount credentials, bypass restrictions, restart real deployments or edit
evidence to satisfy the gate. Keep execution manually controlled. Claude Code
is a developer assistant here, not the runtime Bedrock model or MCP identity.
