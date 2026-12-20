package kingdoms.authz

import rego.v1

# One evaluation against the same OPA store snapshot. No separate revision lookup.
decision := {"allow": allow, "revision": data.release.revision, "trace_id": input.trace_id} if {
    is_object(input)
    is_string(input.trace_id)
    is_string(data.release.revision)
    regex.match("^sha256:[0-9a-f]{64}$", data.release.revision)
}
