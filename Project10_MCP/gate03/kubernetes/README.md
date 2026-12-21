# OpenBao manifests

The renderer produces three Kubernetes JSON Lists: 00-storage-config
(ConfigMap HCL + 10Gi PD PVC), 01-service (private ClusterIP), 02-openbao
(single replica, tokenless restricted Pod). The TLS Secret is created
manually from the validated listener leaf/key; it is never generated
into source files or rendered manifests.

Existing Gate01 default-deny remains unchanged. The authorized operator
uses only a short-lived loopback-bound kubectl port-forward for bootstrap.
Do not create public Ingress or LoadBalancer. Gate02 apps and policies
remain intact. Inspect actual manifests and policy inventory prior to
application.
