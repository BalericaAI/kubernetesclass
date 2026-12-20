package kingdoms.authz_test

import rego.v1
import data.kingdoms.authz

test_known_operator_denied if {
    authz.allow == false with input as {
        "schema_version": "1",
        "trace_id": "91c96007-aef6-4209-a0bc-0195112f2d34",
        "principal": "chewbacca",
        "resource": "falcon",
        "operation": "read",
        "method": "GET",
    }
}

test_unknown_identity_denied if {
    authz.allow == false with input as {"principal": "unknown"}
}

test_untrusted_admin_claim_denied if {
    authz.allow == false with input as {"principal": "hk-47", "role": "admin"}
}

test_empty_input_denied if {
    authz.allow == false with input as {}
}

test_all_baseline_combinations_denied if {
    every principal in ["chewbacca", "darth-malgus", "hk-47"] {
        every resource in ["falcon", "lindworm"] {
            every operation in ["read", "status", "write", "restart", "delete"] {
                authz.allow == false with input as {
                    "principal": principal, "resource": resource, "operation": operation,
                }
            }
        }
    }
}
