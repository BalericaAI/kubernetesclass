# Gate 07 — Controlled cleanup and handoff

After the instructor accepts **final** evidence, retain the private locked PEP, its Service and SA, the original Gate 01–06 resources, OPA v3 release, configs, source and immutable evidence. Remove only the temporary Gate 07 probe and its SA.

```bash
CTX='REPLACE_APPROVED_CONTEXT'
kubectl config current-context
kubectl --context "$CTX" -n security-testing get pod gate07-pep-probe -o wide
kubectl --context "$CTX" -n security-testing get sa gate07-pep-probe
# Compare names, lab labels and UIDs to the accepted final metadata.
kubectl --context "$CTX" -n security-testing delete pod gate07-pep-probe --wait=true
kubectl --context "$CTX" -n security-testing delete sa gate07-pep-probe
kubectl --context "$CTX" -n ops get deploy policy-enforcement-point
kubectl --context "$CTX" -n ops get svc pep-service
```

Never delete another lab's object, shared namespace, backend, PDP, IAM release or credentials. If a check fails, preserve evidence, review actual object identities with the instructor and repair only the explicitly approved disposable objects. Do not replace the existing preflight or final evidence. A new attempt requires a fresh reviewed plan/probe and, if rebuilding components, a new accepted preflight. Do not edit archived metadata to make validation pass.

Gate 08 will reuse the PEP contracts and existing private endpoints. No execution-enabling change, public exposure, or bypass test against other workloads is authorized by this gate.
