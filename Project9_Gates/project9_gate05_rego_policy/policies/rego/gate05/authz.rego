package kingdoms.authz

import rego.v1

# Only an explicitly scoped grant can change the default.
default allow := false

# Gate 06 will move these bindings into separately validated IAM data.
grants := {
    "chewbacca": {"falcon": "operator"},
    "darth-malgus": {"lindworm": "operator"},
    "hk-47": {"falcon": "auditor", "lindworm": "auditor"},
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
    role := grants[input.principal][input.resource]
    input.operation in permissions[role]
}
