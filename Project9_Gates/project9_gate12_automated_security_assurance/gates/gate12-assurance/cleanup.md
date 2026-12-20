# Gate 12 — controlled cleanup and restoration

The master checker never changes cluster objects. The operator is responsible for any manually created probe resources and the approved observer Pod replacement. Use exclusively the instructor-approved cluster and maintenance window. Stop if ownership or scope is uncertain. Preserve every failed/inconclusive report; never erase evidence to retry.

## Temporary probe cleanup (required even if isolation fails)

Read the exact current Pod/SA UIDs and labels in the approved context, compare with the creation observation and the recorded isolation run. If an early failure prevented recording a UID, the instructor must independently prove ownership before deletion. Do not delete a resource just because its name matches. A UID mismatch or uncertainty requires manual review.

```bash
kubectl --context "$CTX" -n security-testing get pod gate10-chopper -o custom-columns=NAME:.metadata.name,UID:.metadata.uid
kubectl --context "$CTX" -n ops get pod gate10-rogue-ops -o custom-columns=NAME:.metadata.name,UID:.metadata.uid
kubectl --context "$CTX" -n security-testing get sa gate10-chopper -o jsonpath='{.metadata.uid}'
kubectl --context "$CTX" -n ops get sa gate10-rogue-ops -o jsonpath='{.metadata.uid}'
# After confirming precise ownership, no concurrent mutation, and review:
kubectl --context "$CTX" -n security-testing delete pod gate10-chopper --wait=true
kubectl --context "$CTX" -n ops delete pod gate10-rogue-ops --wait=true
kubectl --context "$CTX" -n security-testing delete sa gate10-chopper
kubectl --context "$CTX" -n ops delete sa gate10-rogue-ops
```

If partially created, delete only the exact owned existing resources. Confirm Pod and SA names are absent. Preserve the twelve Gate 10 NetworkPolicies. Do not delete OPA, PEP, Falcon, Lindworm, Kong, observer Deployment or PVC. Do not even temporarily open network policy to make recovery easier.

## Observer recovery

Only after isolation PASS and instructor approval. Delete only the exact recorded observer Pod. A normal Deployment replaces it; wait for one Ready Pod with a different UID and same claim UID. If recovery is stuck, preserve evidence and inspect scheduling, PVC attach, quota, API authorization, health and storage. Do not delete the PVC, widen permissions or make the observer run as root. If source Pods changed or logs rotated, report incomplete collection; re-establish approved scope, never silently rewrite evidence.

## End of project

Export all accepted and failed reviewed evidence to approved off-cluster storage; verify hashes against separately maintained trusted digests. Complete final signoff and SpeechOPS. Keep credentials private, revoke lab keys and destroy infrastructure only according to the instructor's separate Terraform teardown and retention plan. Storage deletion and the loss of evidence are irreversible if no backup exists. Stop optional Vertex workflows to avoid unnecessary charges. No broad namespace deletion is part of Gate 12.
