# AI-Assisted Engineering — Gate 01

Start in the lab directory with `claude --permission-mode plan`.
Do not give Claude Code any cloud credentials or access to Terraform state.
Use sanitized excerpts rather than full kubeconfig, tokens or raw cloud
metadata. Actual deployments and IAM changes are performed by the student
after review, using separately authorized privileges. Plan mode and CLAUDE.md
are not substitutes for operating system sandboxing or cloud RBAC.

## Exercise A — Environment detection
Ask: "Read scripts/gate01_common.py and scripts/validate_gate01.py. Explain
how provider detection works, why a provider ID is only secondary evidence,
and why an unknown or mixed platform must not silently select Bedrock."
Student records: expected context, detected platform, endpoint verification,
and how cloud detection differs from model provider choice.

## Exercise B — Least privilege
Ask: "Read the IAM template and ServiceAccount manifest. Which identity can
call Gemini? Does this give it permission to read Kubernetes secrets? Explain
the difference between workload identity, IAM and Kubernetes RBAC."
Student draws the identity flow and explains why no node access key is used.

## Exercise C — Network isolation
Ask: "Explain each default-deny policy and the specific allowed DNS,
metadata and API routes. Are the egress and ingress negative tests
independent? Which positive controls reduce false PASS results?"
Student reviews the rendered manifests; no broad egress is permitted.

## Exercise D — Debug without weakening controls
Ask: "Given this sanitized failure (paste only the check name and status),
propose three hypotheses and a safe read-only test for each. Do not change IAM
or manifests." Student investigates one hypothesis and notes actual evidence.

## Exercise E — Independent review
Ask: "Which security claims are unsupported by the local unit tests? Identify
what live evidence is still needed. Explain why an INCONCLUSIVE control
cannot pass Gate 01." Student locates the evidence and checks it manually.

## Submission
Submit concise answers, proposed changes and accepted/rejected suggestions.
Explain one function from the validator without Claude Code. Never submit
prompts containing secrets or identify a student's real cloud project to
an unauthorized audience.
