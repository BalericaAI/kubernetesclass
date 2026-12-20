# Gate 05 — Cleanup and handoff

After passing final (or instructor-directed rollback), save evidence and acceptance/cleanup notes. Confirm exact context, approved GCP project and lab ID. Confirm owned Pod and SA UIDs equal the final evidence and expected labels, and Secret name/labels match the created temporary object. Do not dump Secret content.

```bash
CTX='REPLACE_APPROVED_CONTEXT'
kubectl --context "$CTX" -n security-testing get pod gate05-opa-service-probe -o jsonpath='{.metadata.uid}{"\n"}{.metadata.labels}{"\n"}'
kubectl --context "$CTX" -n security-testing get sa gate05-opa-service-probe -o jsonpath='{.metadata.uid}{"\n"}{.metadata.labels}{"\n"}'
kubectl --context "$CTX" -n security-testing get secret gate05-opa-probe-token -o jsonpath='{.metadata.uid}{"\n"}{.metadata.labels}{"\n"}'
# Only after instructor verifies ownership:
kubectl --context "$CTX" -n security-testing delete pod gate05-opa-service-probe --wait=true
kubectl --context "$CTX" -n security-testing delete sa gate05-opa-service-probe
kubectl --context "$CTX" -n security-testing delete secret gate05-opa-probe-token
```

If rollback happened prior to probe creation, inspect names and skip absent objects. Never delete a foreign or ambiguous object. Verify temporary names absent. Keep:
- OPA deployment, private Service, runtime SA and TLS Secret.
- Both immutable ConfigMaps, prior and successor release directories, version-pinned approved CLI/image provenance and config.
- The original protected decision token and CA under approved secure storage.
- Evidence, instructor signoff and rollback artifacts.

Do not remove namespaces, existing Gatekeeper/Kong, backend Services or workloads. Do not run broad kubectl delete -f over all earlier Gates. No full infrastructure teardown here.

For Gate 06, use successful Gate 05 final evidence, not rollback evidence. Current policy must still be the reviewed Gate 05 revision. The old deny-all release remains available under controlled approval until the instructor defines retention/decommission policy.
