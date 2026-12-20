# Gate 09 target manifests

The renderer generates build/gate09/target-ingress.yaml, key-auth.yaml, pep-service.yaml, server-ca.yaml, chopper-consumer.yaml and pep-deployment.yaml from accepted prior evidence, reviewed image digest, CA files and hostname. Follow gates/gate09-gateway-integration/README.md for sequencing. Do not recursively apply all manifests; Gate 03 direct routes and Gate 09 target routes are mutually exclusive. The new gateway stays private.
