# Gate 08 — reviewed generated objects

This is a documentation directory, not a kubectl apply target. Run gates/gate08-distributed-authz/render.py with the approved earlier evidence, configs and CLI. It produces build/gate08/opa-config.yaml, opa-deployment.yaml, pep-deployment.yaml, probe-sa.yaml, baseline.yaml, outage.yaml, recovery.yaml and plan.json. The renderer does not create a Secret or write to the cluster. The walkthrough covers the private credential pipe and separate, approved outage/recovery sequence. Keep the previously deployed SA and ClusterIP Services.
