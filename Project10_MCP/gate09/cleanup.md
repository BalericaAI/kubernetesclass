# Gate09 promotion and cleanup

Require live PASS and instructor approval before promotion. Confirm CTX, run ID and reviewed output directories; no whole-namespace or wildcard deletion. Capture sanitized evidence before removing Jobs.

```bash
kubectl config current-context
kubectl --context "$CTX" delete -f rendered-probes/03-network-jobs.json -f rendered-probes/04-rate-job.json
kubectl --context "$CTX" delete -f rendered-probes/00-config.json
kubectl --context "$CTX" -n p10-observability delete secret p10-gate09-falcon-enrollment
python ../gate08/scripts/retire_enrollment.py --public "$PUBLIC" --listener-cert "$LISTENER"
kubectl --context "$CTX" -n p10-mcp-gateway delete configmap p10-gate08-nginx p10-gate08-gw-trust
kubectl --context "$CTX" -n p10-mcp delete configmap p10-gate08-mcp-code p10-gate08-mcp-public
```

Keep the Gate09 refreshed hardened infrastructure (six new transport Secrets, four active ConfigMaps, current Deployments), original Keycloak realm and Gate07 policy/trust, OpenBao trust/CA/PVC, backend Deployments, all default-deny and permanent approved rules, five Gate09 scoped policies, original tokenless SAs, quotas and LimitRanges. Remove test-only enrollment and temporary probe resources. The Gate09 active network agent policies are intentional future workload profiles; there is no running agent Job or active test AppRole after cleanup. The Vertex-probe-sa binding can be retained for future approved inference-only tasks, or removed through existing reviewed Terraform if unused. Never destroy shared VPC, cluster, state or PKI. Temporary leaf expires within seven minutes; removal of enrollment isn't revocation. Stop port-forward; dispose of private credentials using approved storage procedures. A filesystem deletion is not hardware zeroization.

The live validator expects pre-cleanup evidence; do not run it against cleaned-up resources and claim a pass. Document active 30-minute infrastructure leaf lifetime; Gate10 must refresh using the existing CA/identity profiles if expired. Source reconstruction should use the saved public leaf certificate files and Gate09 evidence. If test fails, isolate and preserve failed evidence; shut down finite Jobs and retire test-only enrollment, keep current secure policy, remediate with instructor. Do not restore expired previous secrets or disable TLS, PSS, NetworkPolicy or RBAC.
