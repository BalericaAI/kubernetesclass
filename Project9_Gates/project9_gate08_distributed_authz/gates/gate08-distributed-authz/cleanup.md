# Gate 08 cleanup

Do not clean up before instructor acceptance of final evidence. Confirm OPA has TWO ready replicas at the new Gate 08 release, and PEP remains ready and locked.

```bash
kubectl --context "$CTX" -n policy-system rollout status deployment/opa-runtime --timeout=180s
kubectl --context "$CTX" -n ops rollout status deployment/policy-enforcement-point --timeout=180s
kubectl --context "$CTX" -n ops get pods -l app.kubernetes.io/component=gate08-probe,daneel.lab/id="$LAB_ID"
```

Compare each exact Pod name and UID to the final validator report, and verify the SA belongs to this lab. Remove only accepted probe objects:

```bash
kubectl --context "$CTX" -n ops delete pod gate08-authz-baseline gate08-authz-outage gate08-authz-recovery --wait=true
kubectl --context "$CTX" -n ops delete sa gate08-authz
```

Preserve the permanent private PEP Deployment/SA/Service and scoped immutable decision credential, OPA Deployment/Service and all reviewed prior release ConfigMaps, backends, evidence, and local build/image review records. Do not delete the token or CA required for validating later gates.

If a rollout fails, keep the PEP locked and restore the two replicas of the reviewed active release; seek instructor help before changing any policy revision. Do not automatically roll back IAM privileges. If termination interrupted the outage exercise, restore the approved Deployment to two replicas immediately, verify readiness, and obtain instructor review. No automated recovery means no guarantee of recovery.

Delete no shared namespaces, and stop any local port-forward. Do not expose the probe or deploy it as a Service. Gate 09 can reuse the real HTTPX adapters and must establish trusted identity propagation.
