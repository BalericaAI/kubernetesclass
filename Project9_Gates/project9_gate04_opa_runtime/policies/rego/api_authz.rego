package system.authz

import rego.v1

# This is OPA's own HTTP API policy, NOT the business operation policy.
default allow := false

no_query_parameters if {
    count(object.get(input, "params", {})) == 0
}

authenticated_decision_client if {
    is_string(input.identity)
    crypto.sha256(input.identity) == data.runtime_api.token_sha256
}

# No sensitive payload or diagnostics on unauthenticated health checks.
allow if {
    input.method == "GET"
    input.path == ["health"]
    no_query_parameters
}

allow if {
    authenticated_decision_client
    input.method == "POST"
    input.path == ["v1", "data", "kingdoms", "authz", "allow"]
    no_query_parameters
}

# Release verification is intentionally separate from the business Boolean.
allow if {
    authenticated_decision_client
    input.method == "GET"
    input.path == ["v1", "data", "release", "revision"]
    no_query_parameters
}
# No read of arbitrary data, query/compile API, policies API, or write access.
# No HTTP root/admin identity. Approved maintainers release files via Kubernetes.
