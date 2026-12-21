# Cleanup and promotion

Only operate on your verified Project 10 classroom context. Preserve
Gate 01's namespace, SA, quota and default-deny resources. Do not run
namespace-wide deletes, or touch Project 9. Keep the sanitized live
report and SHA-256 sidecar in instructor-approved storage.

## Promote to Gate 03 after PASS and human review

Delete the three temporary test Jobs using the exact rendered files from
this run. Then remove only the temporary MCP client access policies.
Keep the three applications, MCP egress and both backend ingress policies.
There should be no application ingress to MCP after this step; later
Gates add the approved path.

```bash
kubectl --context "$CTX" delete -f rendered/03-client.json -f rendered/04-denied.json -f rendered/05-after.json
kubectl --context "$CTX" -n p10-mcp delete networkpolicy gate02-mcp-ingress
kubectl --context "$CTX" -n p10-security-testing delete networkpolicy gate02-client-egress gate02-denied-egress
kubectl --context "$CTX" -n p10-mcp get networkpolicy
kubectl --context "$CTX" -n p10-security-testing get networkpolicy
```

After cleanup the live validator is expected to fail on missing test Jobs
and policy exceptions. The retained report describes the completed experiment,
not the current post-cleanup policy inventory.

## Fresh run / full Gate 02 teardown (before later Gates)

First keep any existing evidence for troubleshooting. Delete the exact
Gate 02 Jobs, Deployments, Services and Gate 02 policies; ignore missing
resources only when explicitly expected. Do this before later Gates
depend on these resources. Volatile simulation state is lost.

```bash
kubectl --context "$CTX" delete --ignore-not-found -f rendered/03-client.json -f rendered/04-denied.json -f rendered/05-after.json
kubectl --context "$CTX" delete --ignore-not-found -f rendered/02-mcp.json -f rendered/01-backends.json
kubectl --context "$CTX" delete --ignore-not-found -f rendered/00-policies.json
```

For rerun use a new run_id, regenerate manifests and rerun in order.
Do not reuse completed Jobs or old trace records. Do not delete the shared
registry or cluster; their infrastructure lifecycle belongs to Terraform.
Images and GKE nodes can incur costs until cleaned up by their owner.
