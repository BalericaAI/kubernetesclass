# Gate 01 cleanup

Only remove temporary probe workloads and probe-specific policies; preserve
Project 10 namespaces, baseline quotas/limits, SAs, default-deny and all
Project 9 resources. Keep all JSON evidence before deleting the Jobs.
Confirm current context and compare to the approved config first.

```bash
kubectl config current-context
kubectl --context "$CTX" delete -f rendered/04-vertex.json --ignore-not-found
kubectl --context "$CTX" delete -f rendered/03-final-positive.json --ignore-not-found
kubectl --context "$CTX" delete -f rendered/02-negative.json --ignore-not-found
kubectl --context "$CTX" delete -f rendered/01-positive.json --ignore-not-found
kubectl --context "$CTX" delete -f rendered/00-setup.json --ignore-not-found

python scripts/validate_gate01.py --config config/gate01.local.json \
  --phase baseline --report evidence/baseline-after-cleanup.json
```

If the dedicated Vertex probe IAM binding is no longer needed, have the
Terraform owner review and remove that binding from the existing state. Do
not destroy the GKE cluster, VPC, remote state, existing registry or shared
project. Preserve the probe image through Gate 12 if needed. Do not delete
namespaces unless a separately approved complete Project 10 teardown is
planned. If IAM binding is retained, reserve the vertex-probe-sa solely for
authorized tests, not general agent workloads.
