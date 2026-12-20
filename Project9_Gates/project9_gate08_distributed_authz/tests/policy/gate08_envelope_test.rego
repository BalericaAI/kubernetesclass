package kingdoms.authz_test

import rego.v1
import data.kingdoms.authz

test_gate08_envelope_matrix if {
    every row in data.gate06_expected {
        req := request(row[0], row[1], row[2])
        authz.decision == {"allow": row[3], "revision": data.release.revision, "trace_id": req.trace_id} with input as req
    }
}

test_gate08_no_trace_undefined if {
    not authz.decision with input as {}
}

test_gate08_invalid_revision_undefined if {
    not authz.decision with input as request("chewbacca", "falcon", "read") with data.release.revision as "bad"
}
