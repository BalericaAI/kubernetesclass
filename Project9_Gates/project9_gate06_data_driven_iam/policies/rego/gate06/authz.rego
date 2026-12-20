package kingdoms.authz

import rego.v1

# Only an explicitly scoped grant can change the default.
default allow := false

# Identity assignments live exclusively in reviewed data. Reject invalid IAM
# documents as defense in depth, even if an out-of-band change bypasses Python.
valid_iam if {
    is_object(data.iam)
    object.keys(data.iam) == {"schema_version", "data_version", "bindings"}
    data.iam.schema_version == "1"
    is_number(data.iam.data_version)
    floor(data.iam.data_version) == data.iam.data_version
    data.iam.data_version >= 1
    data.iam.data_version <= 1000000
    is_object(data.iam.bindings)
    count(data.iam.bindings) <= 100
    every principal, scoped in data.iam.bindings {
        regex.match("^[a-z][a-z0-9-]{0,62}$", principal)
        is_object(scoped)
        every resource, role in scoped {
            resource in {"falcon", "lindworm"}
            role in {"operator", "auditor"}
        }
    }
}

permissions := {
    "operator": {"read", "status", "write", "restart"},
    "auditor": {"read", "status"},
}

methods := {
    "read": "GET",
    "status": "GET",
    "write": "POST",
    "restart": "POST",
    "delete": "DELETE",
}

valid_input if {
    is_object(input)
    object.keys(input) == {"schema_version", "trace_id", "principal", "resource", "operation", "method"}
    input.schema_version == "1"
    is_string(input.trace_id)
    regex.match("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", input.trace_id)
    is_string(input.principal)
    is_string(input.resource)
    is_string(input.operation)
    is_string(input.method)
    input.method == methods[input.operation]
}

allow if {
    valid_input
    valid_iam
    role := data.iam.bindings[input.principal][input.resource]
    input.operation in permissions[role]
}
