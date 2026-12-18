# Gate 01 — Cleanup and Handoff

The project namespaces are the foundation for later Gates. Do not delete them when finishing Gate 01.

## Normal completion

1. Ensure the final validator has captured the fresh DNS probe result, and review the evidence.
2. Confirm the expected context, exact endpoint, namespace ownership and the recorded identity. Do not follow cleanup instructions on an unrelated cluster.
3. Inspect the temporary Pod ownership and identity without retrieving secrets:

```bash
kubectl --context "$CTX" -n security-testing get pod gate01-dns-probe \
  -o custom-columns='NAME:.metadata.name,UID:.metadata.uid,LAB:.metadata.labels.daneel\.lab/id,PROJECT:.metadata.labels.app\.kubernetes\.io/part-of,STATUS:.status.phase'
```

4. Compare the UID to the owned probe you created and the approved lab label. If uncertain, stop and ask the instructor. Only after explicit review of the exact temporary resource, delete the probe:

```bash
kubectl --context "$CTX" -n security-testing delete pod gate01-dns-probe
kubectl --context "$CTX" -n security-testing get pod gate01-dns-probe --ignore-not-found
```

Do not use force deletion, wildcard names or a recursive delete. The probe name can be reused; review UID and ownership immediately before deletion. If any other user may change the resource concurrently, have the platform owner perform a UID-preconditioned deletion using its approved procedure instead.

5. Record that the temporary probe is gone and retain all six approved namespace UIDs. Retain reports and manually reviewed evidence as required. A rerun of final validation after probe cleanup requires a new approved fresh probe.

## If abandoning the lab

- Do not delete all namespaces merely because their names match the project.
- Ask the instructor/platform owner to inspect namespace ownership, UID, resources and dependencies, and approve any removal.
- Preserve approved evidence first and coordinate later Gate resources if deployed.
- Do not delete Kong, Gatekeeper, shared Project 8 resources, GKE cluster, network, Terraform state or unrelated services.
- Resolve resources and cloud cost exposure with the infrastructure owner.

## Handoff to Gate 02

Retain falcon, lindworm, policy-system, ops, security-testing and security-observability. Preserve the reviewed local configuration and Gate 01 evidence privately. Confirm KONG-2 acceptance with the instructor before deploying the Falcon/Lindworm workloads.
