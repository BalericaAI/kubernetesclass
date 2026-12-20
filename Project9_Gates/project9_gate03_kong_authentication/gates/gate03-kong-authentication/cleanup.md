# Gate 03 — cleanup and secure handoff

Retain accepted preflight, verify and final reports before removing anything. No shared namespace, gateway, Kong Admin API, Project 8 release or kingdom Deployment may be removed as normal cleanup.

Set independently approved context, compare it with the final evidence and confirm the cluster identity again. The final evidence lists each Gate 03 object's UID. Verify the exact UID, lab labels and name of each resource before delete; do not use label-wide or namespace deletes. For the old Secret, verify its exact name, own labels, creation provenance and unreferenced status with the instructor; display metadata only, never its values. Manual CLI UID checks and deletes are not atomic; coordinate exclusive lab access.

```bash
CTX='REPLACE_APPROVED_CONTEXT'
kubectl --context "$CTX" -n security-testing get kongconsumer gate03-chewbacca \
  -o jsonpath='{.credentials}{"\n"}'
kubectl --context "$CTX" -n security-testing get secret gate03-chewbacca-key-v1 \
  -o jsonpath='{.metadata.uid}{"\n"}{.metadata.labels}{"\n"}'
```

Only after final PASS shows actual old key rejected across all three routes, references contain only v2, and instructor approves:

```bash
kubectl --context "$CTX" -n security-testing delete secret gate03-chewbacca-key-v1
```

Retire the corresponding local old key file from `build/gate03/credentials/` using the approved credential disposal procedure. File deletion is not provable media sanitization. Retain active keys in private approved storage, not the reports.

## Temporary observer

After final evidence and identity proof, remove the route first; confirm KIC reconciles and the observer is no longer reachable on its approved host/path. Check each exact pre-delete UID and ownership with the instructor.

```bash
kubectl --context "$CTX" -n security-testing delete ingress gate03-security-testing
kubectl --context "$CTX" -n security-testing delete kongplugin gate03-key-auth
kubectl --context "$CTX" -n security-testing delete service gate03-identity
kubectl --context "$CTX" -n security-testing delete pod gate03-identity
kubectl --context "$CTX" -n security-testing delete serviceaccount gate03-identity
```

Confirm those names are absent and record cleanup, including old credential retirement and the local private tunnel terminated. Do not remove the TLS Secret in Falcon: the two approved private kingdom routes still need it.

## Fail-safe rollback

If isolation, authN or credential checks fail, stop further probes and obtain instructor change approval. Remove only exact owned Gate 03 direct Ingresses from Falcon/Lindworm and the observer Ingress (not other Project 8 routes). Confirm controller sync and that the route no longer dispatches. Keep backend workloads and valid evidence. Repair the issue and re-establish a reviewed baseline before testing again. Do not reinstate a revoked credential merely to roll back.

## Future handoff

Gate 09 must explicitly inventory and remove any remaining directly routed Gate 03 Ingresses before enabling target routes. Coordinate TLS and plugin/Consumer reuse with that Gate. Gate 10 proves network isolation separately. Record any exception rather than leaving an insecure configuration deployed.
