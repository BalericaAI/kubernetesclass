# Gate04 cleanup and promotion

Use the approved CTX and exact rendered files from this dedicated
Project10 run. Retain the report, hash and instructor-reviewed evidence
first. Do not delete shared namespaces or Project9.

## Promotion after live PASS and review

Remove the three test Jobs, test Secret credentials, probe ConfigMaps
and the temporary test network permissions. Preserve the gateway
Deployment/Service/config/server leaf Secret, OpenBao, Gate01
default denies, Gate02 workloads and the two permanent gateway to MCP
NetworkPolicy exceptions. No normal client ingress remains after
promotion until the next Gate explicitly installs approved access.

```bash
kubectl --context "$CTX" delete -f rendered/03-exercise.json -f rendered/04-denied.json -f rendered/05-after.json
kubectl --context "$CTX" -n p10-security-testing delete secret p10-gate04-client-tls p10-gate04-expired-client-tls
kubectl --context "$CTX" -n p10-security-testing delete configmap p10-gate04-probe p10-gate04-public-trust
kubectl --context "$CTX" -n p10-mcp-gateway delete networkpolicy gate04-gateway-ingress
kubectl --context "$CTX" -n p10-security-testing delete networkpolicy gate04-client-egress gate04-denied-egress
kubectl --context "$CTX" -n p10-mcp-gateway get networkpolicy,svc,pods
```

The retained live report describes the accepted experiment, not the
post-cleanup resources. Validator is expected to fail after probe cleanup.
Stop any OpenBao admin port-forward. Do not persist test keys in repo or
Jira; follow approved secure key disposal. Test certificates expire but
deleting their Secrets does not revoke them. Gate05 needs fresh leaves
and reviewed changes to gateway identity binding and upstream transport.
The retained gateway cert expires after 30m; TCP readiness does not
prove continued TLS usability. Never disable certificate verification to
keep it functioning.

## Fresh rerun or full teardown (only before Gate05 dependencies)

Keep old evidence before rerun. Remove exact Gate04 objects, do not
remove Gate01/02/03 baseline or PKI state. If resources already removed
during promotion, explicitly review ignored-not-found.

```bash
kubectl --context "$CTX" delete --ignore-not-found -f rendered/03-exercise.json -f rendered/04-denied.json -f rendered/05-after.json
kubectl --context "$CTX" delete --ignore-not-found -f rendered/02-gateway.json
kubectl --context "$CTX" delete --ignore-not-found -f rendered/01-policies.json -f rendered/00-config.json
kubectl --context "$CTX" -n p10-mcp-gateway delete secret --ignore-not-found p10-gate04-gateway-tls
kubectl --context "$CTX" -n p10-security-testing delete secret --ignore-not-found p10-gate04-client-tls p10-gate04-expired-client-tls
```

Retain previous rendered directory as controlled evidence, use a fresh
run_id, fresh pair (reuse only the genuine expired fixture if appropriate)
and fresh render directory. Do not overwrite old reports or reuse
completed Jobs as evidence. No public exposure, no blanket policy
deletion and no reinitialization of OpenBao.
