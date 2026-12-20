package kingdoms.authz

import rego.v1

# Gate 04 bootstrap: no grants, regardless of identity, resource or action.
# Gate 05 deliberately extends this canonical module with reviewed rules.
default allow := false
