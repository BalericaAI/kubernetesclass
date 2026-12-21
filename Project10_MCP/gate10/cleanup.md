# Gate10 promotion and cleanup

After live PASS and instructor approval, save sanitized evidence. Confirm CTX and rendered file contents. Remove finite assessment objects and enrollment only. If failed, preserve failure evidence before shutting down probes; consult instructor for forward repair. No whole-namespace deletion.

```bash
kubectl --context "$CTX" delete -f rendered-probes/01-falcon.json -f rendered-probes/02-lindworm.json
kubectl --context "$CTX" delete -f rendered-probes/00-config.json
kubectl --context "$CTX" -n p10-observability delete secret p10-gate10-falcon-enrollment p10-gate10-lindworm-enrollment
python ../gate08/scripts/retire_enrollment.py --public "$PUBLIC" --listener-cert "$LISTENER"
kubectl --context "$CTX" -n p10-mcp-gateway delete configmap p10-gate09-nginx p10-gate09-gw-trust
kubectl --context "$CTX" -n p10-mcp delete configmap p10-gate09-mcp-code p10-gate09-mcp-public
```

Retain the six Gate10 transport Secrets, four ConfigMaps, existing deployments, private Services, CA trust, policy, defaults and all Gate09 network controls. Retain public Gate08, Gate09 and Gate10 leaf/chain files for reconstruction. Removing enrollment does not revoke still-valid client leaves; test leaves expire within seven minutes. Preserve only public certificates and sanitized evidence where approved; dispose of private credentials according to operator policy. Stop port-forward. No shared infrastructure teardown. Gate11 must refresh infrastructure certificates on resume using the controlled procedure; do not assume the short-lived leaves remain valid.
