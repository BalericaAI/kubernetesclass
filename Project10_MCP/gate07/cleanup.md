# Controlled promotion — Gate07

After live PASS retain the report and its hash, and authorized sanitized evidence. Original CTX and rendered files. No wildcard deletion, no shared namespace deletion.

```bash
kubectl --context "$CTX" delete -f rendered/07-matrix.json -f rendered/08-unavailable.json -f rendered/09-malformed.json -f rendered/10-after.json
kubectl --context "$CTX" delete -f rendered/06-probe-policy.json
kubectl --context "$CTX" -n p10-security-testing delete secret p10-gate07-ai-client p10-gate07-other-client p10-gate07-client-credentials
kubectl --context "$CTX" -n p10-security-testing delete configmap p10-gate07-probe p10-gate07-probe-public
kubectl --context "$CTX" -n p10-policy-system delete configmap p10-gate07-malformed
kubectl --context "$CTX" -n p10-policy-system get deploy,svc,networkpolicy
```

Keep normal OPA Deployment, private Service, approved immutable policy/trust ConfigMaps, OPA TLS and MCP-to-PDP client Secret, both permanent policies, Gate06 realm, Keycloak TLS, NGINX/MCP operational secrets and configs, prior permanent policies, backend and OpenBao infrastructure. Gate08 can replace operational leaf Secrets and enrollment deliberately. Deleting probe Secrets does not revoke certs or tokens. The validator expects the live-test inventory, so do not rerun after cleanup and claim the evidence is live.

If a failure happens during fault injection, first restore the approved deployment with `kubectl --context "$CTX" apply -f rendered/03-opa.json`, verify rollout; remove probe policies, stop remaining Jobs, preserve failed evidence. If unsure, isolate lab; do not switch to insecure rollback. Since the renderer guards against partial previous cutover, instructor-reviewed forward recovery with fresh materials is necessary. Stop port-forward and dispose of private material under approved procedures.
