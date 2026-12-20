# Gate 10 NetworkPolicy manifests

Run gates/gate10-network-isolation/render.py from the Project 9 root after Gate 09 acceptance. Review the actual generated YAML-compatible JSON manifests under build/gate10/policies/ (12 separate files):

- ops, policy-system, falcon, lindworm: gate10-default-deny
- ops: gate10-allow-kong-to-pep
- policy-system, falcon, lindworm: gate10-allow-pep-to-opa/falcon/lindworm (one per target)
- ops: gate10-allow-pep-egress-opa/falcon/lindworm (three)
- ops: gate10-allow-pep-dns

The exact lab ID, actual Kong namespace/Service selector and approved workload selectors are generated, not hardcoded. Apply only after preflight and baseline PASS, follow the Gate 10 README sequence, and leave policies in place for Gate 11. Do not recursively apply previous gate resources or delete unowned NetworkPolicies. Future observability access, if required, needs a separately scoped reviewed policy; none is opened in this gate.
