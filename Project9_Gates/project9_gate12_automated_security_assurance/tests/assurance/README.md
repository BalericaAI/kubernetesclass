# Automated assurance checker

Read gates/gate12-assurance/README.md first. Run all_gates_checker.py from the existing project root, not from a standalone extracted subset. It reuses earlier reviewed test contracts and is operator-side; it is not deployed to Kubernetes.

- schemas.py: stable checks, mandatory phase inventory, ten invariants and strict Pydantic results.
- reporting.py: JSON/Markdown/JUnit, sanitized records, SHA-256, explicit incomplete checks and verification against an independently reviewed manifest digest.
- local_suite.py and checks/local.py: exact test discovery/counts; pin OPA. Skips block PASS.
- checks/contracts.py: cross-phase frozen source and review, evidence reconstruction and correlation, source scope, retention comparison.
- checks/live.py: earlier trusted runtime checks, exact current edge and CNI tests, observed receipts and recovery, historical failure proof.
- all_gates_checker.py: phases, fail-closed orchestration and no direct Kubernetes writes.

Offline (CI): `python tests/assurance/all_gates_checker.py --phase offline --offline-opa-version APPROVED_VERSION`.

Live: only with instructor-reviewed exclusive lab and the staged instructions. No overall GO from the offline phase, from prior PASS reports alone, or from a dashboard/model response. Do not suppress exceptions or skipped mandatory cases, edit expected case matrices to make an insecure system pass, deploy older gate manifests recursively, or upload sensitive evidence to hosted CI.
