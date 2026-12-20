# Gate 10 cleanup and recovery

After final PASS and instructor acceptance, check both exact probe Pod and SA identities against accepted final evidence. Delete only those four test resources, leaving policies and application components intact.

```bash
kubectl --context "$CTX" -n security-testing get pod gate10-chopper -o custom-columns=NAME:.metadata.name,UID:.metadata.uid
kubectl --context "$CTX" -n ops get pod gate10-rogue-ops -o custom-columns=NAME:.metadata.name,UID:.metadata.uid
# Compare exact IDs and SA ownership to accepted report.
kubectl --context "$CTX" -n security-testing delete pod gate10-chopper
kubectl --context "$CTX" -n ops delete pod gate10-rogue-ops
kubectl --context "$CTX" -n security-testing delete sa gate10-chopper
kubectl --context "$CTX" -n ops delete sa gate10-rogue-ops
```

No automated policy rollback. If policy rollout breaks traffic, halt new lab requests, preserve logs and plan, confirm approved allow rules/labels/CNI. Repair only reviewed owned resources, never remove namespace default-deny to force green. Instructor may authorize an explicitly private recovery window; keep legacy routes absent. Re-establish full proof before reopening. Do not delete namespaces, accepted evidence, active keys, CA files or prior releases. Do not relax RBAC or DNS after a failure. Leave the twelve policies installed for Gate 11.
