# Gate05 promotion and recovery

Keep actual live PASS, SHA256 sidecar, instructor-reviewed evidence. Use exact context and run_id. Never print keys or restore plaintext.

## Promote after signoff

```bash
kubectl --context "$CTX" delete --ignore-not-found -f rendered/06-direct-policy.json
kubectl --context "$CTX" delete -f rendered/05-exercise.json -f rendered/07-direct.json -f rendered/08-after.json
kubectl --context "$CTX" delete -f rendered/04-client-policy.json
kubectl --context "$CTX" -n p10-security-testing delete secret p10-gate05-ai-client p10-gate05-other-peer
kubectl --context "$CTX" -n p10-security-testing delete configmap p10-gate05-probe p10-gate05-probe-public
kubectl --context "$CTX" -n p10-mcp get networkpolicy,svc,pods
kubectl --context "$CTX" -n p10-mcp-gateway get networkpolicy,svc,pods
```

Keep gateway/MCP Deployments/Services, three operating TLS Secrets, code/trust configmaps and two permanent Gate05 policies. Keep Gate02 backend rules, Gate01 baseline and OpenBao. No client ingress remains until later gates explicitly enable it. Report describes accepted experiment, not post-cleanup state; validator expected to fail after cleanup. Operational certs expire and TCP readiness is not expiry-aware.

## Failure or expiration

Immediately remove direct rules (first command above), stop test Jobs and retain failed evidence. Stop port-forward. If cutover partially succeeded, do not restore plaintext to obtain PASS. Have instructor isolate by deleting Gate05 temporary/permanent policies and, if needed, scale only gateway and MCP apps to zero. Do not delete OpenBao state, backend workloads or namespaces. Review exact state, fresh keys and controlled forward-only rollout. Renderer normal path demands prior Gate04 inventory, so partial migration intentionally needs instructor intervention. Never fabricate predecessor evidence.

Delete test key files per approved secure storage disposal. Secret deletion is not certificate revocation. Compromised certs require authorized PKI response; CRL/OCSP enforcement not implemented. Keep constrained PKI roles for later gates.
