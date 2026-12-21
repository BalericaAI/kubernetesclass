# Rendered Kubernetes manifests

Use scripts/prepare_gate11.py --phase live with approved image digest and StorageClass. It verifies original lineage and performs read-only preflight, then renders immutable input ConfigMap and single-writer PVC, bounded start, acknowledge, reject and resume Jobs. Only apply relevant phase. Existing vertex-probe-sa and Gate09 Vertex egress are reused. No new namespace, public Service, egress rule, role or Secret. See README.
