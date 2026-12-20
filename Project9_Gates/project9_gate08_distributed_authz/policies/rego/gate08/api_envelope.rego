package system.authz

import rego.v1

# Adds only the exact authenticated decision document. Existing rules unchanged.
allow if {
    authenticated_decision_client
    input.method == "POST"
    input.path == ["v1", "data", "kingdoms", "authz", "decision"]
    no_query_parameters
}
