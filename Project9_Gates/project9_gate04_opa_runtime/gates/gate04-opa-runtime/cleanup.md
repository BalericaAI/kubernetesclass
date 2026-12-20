# Gate 04 — controlled cleanup and handoff

Retain accepted verify and final evidence and reviewed immutable policy release. Verify approved context, cluster and names/namespace/UID/owner labels immediately before changes. Coordinate exclusive lab access; manual UID checks are not atomic deletion preconditions.

## Normal cleanup after final PASS and instructor approval

Remove only the temporary service probe, its service account and its credential Secret. Validate Pod and SA UIDs against final evidence; verify the Secret's exact name, creation provenance and ownership labels using metadata-only output, not its values.

```bash
CTX='REPLACE_APPROVED_CONTEXT'
kubectl --context "$CTX" -n security-testing get pod gate04-opa-service-probe -o jsonpath='{.metadata.uid}{"\n"}'
kubectl --context "$CTX" -n security-testing get serviceaccount gate04-opa-service-probe -o jsonpath='{.metadata.uid}{"\n"}'
kubectl --context "$CTX" -n security-testing get secret gate04-opa-probe-token -o jsonpath='{.metadata.uid}{"\n"}{.metadata.labels}{"\n"}'
# Only after instructor verifies identities and approves:
kubectl --context "$CTX" -n security-testing delete pod gate04-opa-service-probe --wait=true
kubectl --context "$CTX" -n security-testing delete serviceaccount gate04-opa-service-probe
kubectl --context "$CTX" -n security-testing delete secret gate04-opa-probe-token
```

Removing the probe Secret does not revoke the credential held by the approved local decision client. The client credential remains active for subsequent Gates; store it privately with appropriate retention and approval. No keys, cert private keys or tokens in reports/Git. Record cleanup, stopped localhost port-forwards, and both OPA Pods Ready.

**Keep** the OPA Deployment, ServiceAccount, ClusterIP Service, immutable active policy ConfigMap and server TLS Secret in policy-system. Keep the kingdoms, Project 8 Kong/Gatekeeper and original namespaces. Policy revisions are reviewed through release management, not deletion of the active ConfigMap.

## Recovery and stop conditions

If a canary management write unexpectedly succeeds, stop verification, record safe case ID and status, isolate the affected disposable instance with instructor direction and investigate OPA API authorization. Do not read or modify arbitrary production paths and do not use the management API to patch the security rules. Recreate only the approved affected Pod from the immutable reviewed release once the root cause is corrected; reverify all workloads.

If OPA TLS or exposure is unsafe, stop use of the service and have the instructor approve exact owned resource remediation. Do not expose port 8181 to troubleshoot. For a future reviewed rollout, retain previous immutable ConfigMap and source, coordinate traffic stop/fail-closed behavior and verify the active revision on both replacement replicas before declaring cutover. Never revert to a compromised credential.

Normal cleanup is not full project teardown. Only the instructor coordinates teardown of persistent components.
