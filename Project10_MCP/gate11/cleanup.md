# Cleanup and handoff

Preserve sanitized live.json, hash, config and dashboard/metrics summary with instructor acceptance. Retain prior gate evidence. Verify context and manifest names. No whole namespaces, IAM, PKI, policy, cluster or VPC deletion. Delete only Jobs actually created and complete; after reviewer confirms no writer:

```bash
kubectl --context "$CTX" delete -f rendered-live/01-start.json --ignore-not-found
kubectl --context "$CTX" delete -f rendered-live/02-acknowledge.json --ignore-not-found
kubectl --context "$CTX" delete -f rendered-live/03-reject.json --ignore-not-found
kubectl --context "$CTX" delete -f rendered-live/04-resume.json --ignore-not-found
```

PVC contains sensitive internal workflow metadata (not raw secrets); retain if needed by instructor and account for disk cost. The next delete may irreversibly delete checkpoint storage depending on StorageClass reclaim policy. Only after approved retention/export (keep source evidence separately), delete:

```bash
kubectl --context "$CTX" delete -f rendered-live/00-input.json
```

Retain existing vertex-probe-sa, IAM grant, Gate09 network policy, platform and trust. Gate12 must distinguish historical evidence from fresh operational verification and refresh short-lived infrastructure leaves before gateway regression. If any gate failed, preserve evidence; do not alter controls to get PASS.
