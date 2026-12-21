package project10.authz

import rego.v1

default allow := false

allow if {
    some principal in data.catalog.principals
    principal == input.principal
    some grant in data.catalog.grants
    grant.client_id == principal.client_id
    grant.tool == input.tool
    grant.resource == input.resource
}

decision := {"allow": allow, "revision": data.catalog.revision, "request_id": input.request_id}
