# Gate 09 cleanup and failure recovery

Retain accepted evidence, image reviews, policy releases, config and active trust material. After final PASS and instructor signoff only, compare UIDs/ownership and check that no consumer references the old v2 name. Remove only the retired credential:

```bash
kubectl --context "$CTX" -n security-testing get kongconsumer gate03-chewbacca -o jsonpath='{.credentials}'
kubectl --context "$CTX" -n security-testing delete secret gate03-chewbacca-key-v2
```

Never print keys. Securely retire the local revoked keys after approval; keep active keys private for Gate 10. Preserve the prior public edge CA and approved active certificates. Preserve PEP Deployment/SA/Service, target Ingress/plugin, both upstream trust artifacts, active credentials, OPA and backends. Remove legacy plugin/edge TLS objects only if instructor verifies no references and exact ownership. No namespace deletion. Stop port-forwards.

If a test fails, stop traffic at the new target (delete only reviewed Gate 09 Ingress with instructor coordination), preserve evidence, fix trust/policy and rerender/re-review. Never restore direct routes for convenience. If a Kong client key may be compromised, stop target traffic and rotate the exclusive client CA/leaf in a reviewed procedure: issuing another leaf alone will not revoke the leaked one. No automated revocation in this lab. Gate 10 requires fresh accepted final evidence.
