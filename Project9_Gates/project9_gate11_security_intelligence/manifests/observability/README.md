# Gate 11 observability manifests

These manifests are rendered from accepted Gate 10 evidence and reviewed Gate 11 configuration, not static templates with guessed Pod names or image tags. Run gates/gate11-security-intelligence/render.py from Project 9 root. The ten generated Kubernetes manifests in build/gate11/ are JSON-formatted YAML:

- observer-sa.yaml
- ops-observer-role.yaml / ops-observer-binding.yaml
- falcon-observer-role.yaml / falcon-observer-binding.yaml
- lindworm-observer-role.yaml / lindworm-observer-binding.yaml
- evidence-pvc.yaml
- intelligence-config.yaml (immutable, approved source identities, curated accepted observations)
- intelligence-deployment.yaml

plan.json binds manifest and reviewed source hashes. Follow the Gate 11 README's staged creation and validation. There is no Service, Ingress, cluster-wide RBAC or new rule to open Gate 10's protected networks. Never apply an entire project manifest directory recursively.
