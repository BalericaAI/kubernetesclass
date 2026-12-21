package system.authz

import rego.v1

default allow := false

# OPA's TLS authentication populates identity from the verified client subject.
# In addition to network isolation, no management API access is granted.
allow if {
    input.identity == "CN=mcp-policy-client.p10-mcp.svc.cluster.local"
    input.method == "POST"
    input.path == ["v1", "data", "project10", "authz", "decision"]
}
