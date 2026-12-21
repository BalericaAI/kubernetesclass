# Gate08 promotion / cleanup

After live PASS retain sanitized report and SHA256 sidecar; keep the signed CRL and fault report securely as local instructor evidence. No keys, enrollment credentials or raw token data in Jira or repo. Use actual previous CTX and rendered directory; never use wildcard namespace deletion.

Restore normal ingress FIRST if the controlled outage was interrupted:

```bash
kubectl --context "$CTX" apply -f rendered/02-bao-ingress.json
kubectl --context "$CTX" -n p10-pki get networkpolicy
```

After completed validation:

```bash
kubectl --context "$CTX" delete -f rendered/07-rotate.json -f rendered/08-recover.json
kubectl --context "$CTX" -n p10-security-testing delete networkpolicy gate08-worker-egress
kubectl --context "$CTX" -n p10-mcp-gateway delete networkpolicy gate08-gateway-worker-ingress
kubectl --context "$CTX" -n p10-identity delete networkpolicy gate08-issuer-worker-ingress
kubectl --context "$CTX" -n p10-pki delete networkpolicy gate08-bao-worker-ingress
kubectl --context "$CTX" -n p10-security-testing delete secret p10-gate08-falcon-enrollment p10-gate08-lindworm-enrollment
kubectl --context "$CTX" -n p10-security-testing delete configmap p10-gate08-worker p10-gate08-worker-public
kubectl --context "$CTX" -n p10-security-testing delete sa gate08-falcon-sa gate08-lindworm-sa
python scripts/retire_enrollment.py --public "$PUBLIC" --listener-cert "$LISTENER"
```

Type RETIRE-GATE08 to disable only the temporary AppRole mount and remove the two Gate08-specific short-lived signing roles/ACLs (operator authorized). OpenBao CA, prior roles, CRL, PVC, and listener remain. All remaining test certificates expire within seven minutes; removal of AppRole/Secret alone is not certificate revocation. Worker Job memory and generation paths removed. Keep the original realm Secret, Gate08 operational 30m infrastructure Secret mounts/services, normal OPA Gate07 config/policy, newly hardened MCP/gateway code/config, Gate08 permanent MCP egress and Bao MCP ingress, prior permanent rules. No normal worker ingress remains. Subsequent gates need fresh operator-reviewed enrollment and current infrastructure certs.

If failure occurs, immediately restore the scoped ingress policy, stop only Gate08 Jobs, remove temporary probe rules, preserve failed evidence and consult instructor. The ordinary renderer deliberately refuses partial preexisting Gate08 resources; perform reviewed forward recovery, not a plaintext or insecure rollback. If infrastructure cert expiry approaches, stop and isolate; no turning off verification. Do not delete OpenBao or its CA; do not revoke arbitrary certificates. Delete credential files by approved storage procedures; do not assume file removal equals secure zeroization. Stop loopback port-forward.
