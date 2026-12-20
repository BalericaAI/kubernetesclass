# Gate 06 — Cleanup and handoff

Preserve preflight, baseline, revoked and final evidence, distinct human approval of restoration, and any failure/rollback evidence. Record temporary object UIDs and labels; only remove resources after instructor confirms approved context/project and exact ownership. Do not display Secret data.

```bash
CTX='REPLACE_APPROVED_CONTEXT'
for STAGE in baseline revoked restored; do
  N="gate06-opa-service-probe-$STAGE"
  kubectl --context "$CTX" -n security-testing get pod "$N" --ignore-not-found -o jsonpath='{.metadata.uid}{"\n"}{.metadata.labels}{"\n"}'
  kubectl --context "$CTX" -n security-testing get sa "$N" --ignore-not-found -o jsonpath='{.metadata.uid}{"\n"}{.metadata.labels}{"\n"}'
done
kubectl --context "$CTX" -n security-testing get secret gate06-opa-probe-token --ignore-not-found -o jsonpath='{.metadata.uid}{"\n"}{.metadata.labels}{"\n"}'
```

Compare each probe Pod/SA UID against its corresponding stage evidence. Compare temporary Secret UID to creation record. If absent, skip; if foreign/unexpected, stop and reconcile. Only after authorization:

```bash
(
  set -e
  for STAGE in baseline revoked restored; do
    N="gate06-opa-service-probe-$STAGE"
    kubectl --context "$CTX" -n security-testing delete pod "$N" --ignore-not-found --wait=true
    kubectl --context "$CTX" -n security-testing delete sa "$N" --ignore-not-found
  done
  kubectl --context "$CTX" -n security-testing delete secret gate06-opa-probe-token --ignore-not-found
)
```

Verify temporary names absent. Retain:
- OPA runtime Deployment, Service, SA, original TLS Secret, two Ready Pods; no other permanent infrastructure was added.
- All three versioned Gate 06 ConfigMaps and old Gate 04/05 ConfigMaps for approved retention; release dirs and guarded manifests.
- Protected original decision token/CA, approved configuration, evidence and approvals.
- Current IAM v3 restored policy and final run if successful. Keep approved rollback evidence if failure; do not treat rollback as Gate 06 success.

Gate 07 will rely on the accepted restored final run. Do not delete or alter namespaces, Kong, Gatekeeper, backend workloads or IAM release ConfigMaps. If a partial release needs recovery, coordinate with instructor and reconcile every resource; never broadly delete current or historical source.
