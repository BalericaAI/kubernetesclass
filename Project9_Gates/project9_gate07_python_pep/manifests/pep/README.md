# Gate 07 generated PEP manifests

Do not kubectl apply this directory. The reviewed renderer generates deployment-specific JSON-compatible YAML under build/gate07/manifests/:

- pep-sa.yaml
- pep-deployment.yaml
- pep-service.yaml
- gate07-probe-sa.yaml
- gate07-probe.yaml
- plan.json (not a Kubernetes object)

This avoids mutable image tags and unreviewed placeholder substitutions. The renderer binds the approved local source hash, Gate 06 restored revision and unique probe ID. See gates/gate07-pep/README.md for preflight, review and explicitly scoped create commands. The private runtime has no mounts or API token and no trusted identity adapter; readiness does not unlock dispatch.
