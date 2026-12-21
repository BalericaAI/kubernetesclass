# Kubernetes manifests

Render environment-specific JSON Kubernetes List manifests with scripts/render_gate10.py. The source is the previous gates' exact hardened objects; the renderer performs prior-evidence linkage and inventory checks. No new NetworkPolicy or public Service. The refresh phase rebrands six leaf Secret references and four immutable public ConfigMaps (never creates/publishes private keys), updating four Deployments. Probe phase generates two finite per-actor Jobs, tokenless SA and exact public code, trust and target snapshots. Review manifests before applying. See README.
