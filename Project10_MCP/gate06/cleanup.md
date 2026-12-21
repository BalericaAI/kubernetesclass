# Gate06 — controlled promotion and cleanup

After live PASS, keep report/hash and sanitized instructor-reviewed evidence. Use same CTX, RUN_ID and rendered directory. No wildcard or shared namespace deletion.

```bash
kubectl --context "$CTX" delete -f rendered/06-exercise.json -f rendered/07-after.json
kubectl --context "$CTX" delete -f rendered/05-probe-policy.json
kubectl --context "$CTX" -n p10-security-testing delete secret p10-gate06-ai-client p10-gate06-client-credentials
kubectl --context "$CTX" -n p10-security-testing delete configmap p10-gate06-probe p10-gate06-probe-public
kubectl --context "$CTX" -n p10-identity get svc,pods,networkpolicy
kubectl --context "$CTX" -n p10-mcp get svc,pods,networkpolicy
```

Retain Keycloak (TLS Secret and realm Secret), gateway and MCP operational leaf Secrets/deployments/services/config, Gate05 permanent app rules, Gate06 first two issuer rules, Gate02 backends/PKI/default denies. Probe credentials removed from cluster probe namespace; the issuer realm still contains disposable clients until approved decommission. Deleting a Secret does not revoke certificates or tokens. Short-lived operational certificates expire; no normal client ingress remains after promotion. Evidence refers to actual test period, post-cleanup validator expected to fail.

If failure occurs, remove only Gate06 temporary probe policies immediately and stop Jobs. Preserve failed evidence; isolate gateway/MCP and issuer if necessary, no rollback to plaintext or unauthenticated paths. Ordinary renderer requires exact prior Gate05 state, so a failed partial cutover needs instructor-reviewed forward recovery with fresh materials; do not forge previous evidence. The ephemeral Keycloak DB and keys change if Pod recreated; re-import reviewed realm and reload MCP JWKS, re-run acceptance. No production workload or OpenBao deletion. Stop port-forward. Securely dispose of private material according to storage procedures.
