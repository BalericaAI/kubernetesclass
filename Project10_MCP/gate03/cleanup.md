# Gate03 — cleanup and promotion

## Promote to Gate04 after PASS and human review

Stop the loopback port-forward (Ctrl-C). Verify no leftover admin
port-forward, no broad allow policy, no exposed service, no tokens/shares
in shell history, environment, local repo, cloud logs or Kubernetes Secrets.
Retain the verified evidence, public CA certs and fingerprint records in
approved storage. The test tokens have been revoked; if validation failed
before revocation, they have explicit max TTL ten minutes—inspect with the
operator, revoke them and investigate. Token revocation does not revoke
previously issued leaves. Gate04 requires freshly issued leaf pair, not
expired test or existing key. Keep OpenBao Deployment, PVC, private Service,
listener Secret and both signing engines. Keep both offline roots protected.
Use authorized local bootstrap forward when Gate04 needs fresh issuance;
do not add broad application access to OpenBao.

The listener certificate is valid for 24h. If expired, create a new
listener key and CSR, sign offline through the same bounded listener
ceremony, verify exact certificate and key, and have the operator replace
only the listener TLS Secret and restart the OpenBao deployment
with the same PVC. Expect manual unseal; do not initialize again.
Review planned downtime or backup needs; maintain the trusted offline
bootstrap CA and check fingerprints. Stop and review if the bootstrap CA
nears expiry. This manual listener lifecycle is not Gate08 leaf automation.

## Teardown (disposable lab only, explicit instructor approval)

Keep the CA roots offline and preserve required evidence/backups before
teardown. Check all dependent Gates; do not delete a live issuer or PVC
if Gate04-12 depend on it. A PVC delete may destroy private intermediate
keys and Raft data. This is not a generic remediation step. Only for a
disposable abandoned Project 10 run using the explicit approved context:

```bash
kubectl --context "$CTX" delete -f rendered/02-openbao.json -f rendered/01-service.json
kubectl --context "$CTX" -n p10-pki delete configmap openbao-config
kubectl --context "$CTX" -n p10-pki delete secret openbao-listener-tls
# STOP: review storage reclaim behavior and verify instructor authorization
# before intentionally deleting openbao-data PVC. This is destructive:
# kubectl --context "$CTX" -n p10-pki delete pvc openbao-data
```

Do not delete p10-pki namespace, Gate01 policies or Gate02 apps. For
recovery rather than teardown, use approved Raft backup/restore and
unseal recovery; don't blindly initialize a new CA to replace the old one.
