# Runtime policy and data

The common law of Falcon and Lindworm is source-controlled here, not embedded in Kong or the Python backends.

- `rego/authz.rego`: business decision; Gate 04 is deny-all. The reviewed Gate 05 successor introduces explicit resource/action grants.
- `rego/api_authz.rego`: protects OPA itself. This policy denies administrative and arbitrary query APIs; the decision-client has access only to the fixed decision and revision endpoint, plus availability health.
- `data/bootstrap.json`: synthetic bootstrapping metadata, no IAM grants or raw credentials.
- `release/`: immutable release builder, strict local OPA checks and revision binding.
- `../tests/policy/`: independent expected Rego test cases. Gate 04 deny-all tests intentionally change when the Gate 05 policy is approved; retain previous release/evidence.

Never use policy files as a secret store or allow an AI agent to change rules or role data. The future PEP controls dispatch based on explicit Boolean decisions.
