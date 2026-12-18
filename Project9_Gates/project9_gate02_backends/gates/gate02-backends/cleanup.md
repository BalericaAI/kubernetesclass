# Gate 02 — Cleanup and recovery safety

Gate 02 introduces persistent backends required by later Gates and one temporary probe. **Normal cleanup keeps both kingdoms.** Never delete a namespace, Deployment, Service, or service account as a routine Gate 02 cleanup. Do not uninstall Kong, Gatekeeper, or Terraform-managed infrastructure.

## Temporary probe

Obtain the approved context independently. Repeat the validator identity checks and inspect the named object before deletion. Confirm the namespace UID, the ownership labels (`app.kubernetes.io/part-of: project9-opa-runtime`, lab ID), and exact probe UID against the accepted verify or final evidence. If it is missing, record that; if it is a different UID or has unexpected ownership, stop. Keep the evidence before performing cleanup.

```bash
CTX='REPLACE_APPROVED_CONTEXT'
kubectl --context "$CTX" -n security-testing get pod gate02-backend-probe \
  -o jsonpath='{.metadata.uid}{"\n"}{.metadata.labels}{"\n"}'
```

Only after review and approval:

```bash
kubectl --context "$CTX" -n security-testing delete pod gate02-backend-probe --wait=true
kubectl --context "$CTX" -n security-testing get pod gate02-backend-probe --ignore-not-found
```

If shared/concurrent automation may replace the object, stop and coordinate exclusive access first; these manual commands are not atomic UID-preconditioned deletion.

## Falcon recovery

See Gate 02 README section 10. This is a separate, approved, one-time, named Pod deletion. Deleting a Deployment is not an acceptable substitute. Restore the environment to Ready and repeat the fresh probe. If the exercise fails, preserve evidence and investigate rather than issuing mass deletions or scaling another student's resources.

## End of Gate

Retain the accepted baseline and final evidence, configuration/approval references, and cleanup confirmation in the restricted evidence store. Keep rendered plans locally for reproducibility; don't publish config or internal identifiers. Leave Falcon and Lindworm available for Gate 03. Instructors must coordinate any eventual project teardown with the full project teardown instructions.
