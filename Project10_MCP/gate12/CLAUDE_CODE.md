# Claude Code exercises

Use Claude Code in gate12 on code and the packaged **mock** examples. Before opening source, confirm CLAUDE.md scope and restrict it to approved files; do not grant shell-wide cloud credentials. Do not use auto-accept/unsafe permission modes. It is a development assistant, not the gate validator.

## Exercise 1 — review
Prompt: "Review core.py and validate_gate12.py for a path that might confuse simulated evidence with live evidence. Identify the exact check and propose a negative test. Do not edit files or run cloud commands."
Student: explain how phase, job time and report lineage prevent accidental promotion; why a malicious writer can still rehash.

## Exercise 2 — test
Prompt: "Write a local-only unit test demonstrating that a denied request with a backend receipt must block acceptance. Use synthetic fixtures, no cluster/API calls."
Student: run test, explain the observed result. Keep fabricated reports in temporary directories, not evidence/live.json.

## Exercise 3 — reason about time
Prompt: "Explain why a prior successful certificate rotation does not prove today's handshake succeeds. What is proven by the operational snapshot, and what is not?"
Student: draw the stages. Discuss key regeneration, revalidation before cleanup, validity windows, historical proof and drift.

## Exercise 4 — multi-cloud architecture
Prompt: "Describe a separate EKS/Bedrock acceptance adapter that retains the same gate semantics, without implementing or changing the GKE gate."
Student: enumerate IAM, IRSA/Pod Identity, network/endpoint and explicit Bedrock provider checks; mark AWS NOT_TESTED now.

## Exercise 5 — senior engineer review
Prompt: "Challenge the final signoff procedure. Separate bugs that can cause false PASS from residual limitations, and design a signed or tamper-evident report store. Do not assert compliance or authorize a change."
Student: explain what the code does not prove; record improvement in Jira as a draft. Instructor reviews proposed patch before any merge; rerun mock suite and new live assessment after changes.
