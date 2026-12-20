package kingdoms.authz_test

import rego.v1
import data.kingdoms.authz

# Independent approval fixture; never import policy grants or permissions as the oracle.
methods := {"read": "GET", "status": "GET", "write": "POST", "restart": "POST", "delete": "DELETE"}

request(p, r, o) := {"schema_version": "1", "trace_id": "12345678-1234-4234-8234-123456789abc", "principal": p, "resource": r, "operation": o, "method": methods[o]}

test_matrix_shape if {
    count(data.gate05_expected) == 30
    count({[row[0], row[1], row[2]] | some row in data.gate05_expected}) == 30
    count([row | some row in data.gate05_expected; row[3] == true]) == 12
    count([row | some row in data.gate05_expected; row[3] == false]) == 18
}

test_all_thirty_decisions if {
    every row in data.gate05_expected {
        req := request(row[0], row[1], row[2])
        authz.allow == row[3] with input as req
    }
}

test_malformed_requests_denied if {
    good := request("chewbacca", "falcon", "read")
    bad := [
        {}, null, [], "read",
        object.remove(good, {"trace_id"}),
        object.union(good, {"role": "admin"}),
        object.union(good, {"principal": "unknown"}),
        object.union(good, {"resource": "FALCON"}),
        object.union(good, {"operation": "exec"}),
        object.union(good, {"method": "POST"}),
        object.union(good, {"schema_version": 1}),
        object.union(good, {"trace_id": "invalid"}),
        object.union(good, {"trace_id": "12345678-1234-4234-8234-123456789ABC"}),
        object.union(good, {"principal": ["chewbacca"]}),
        object.union(good, {"resource": null}),
        object.union(good, {"operation": 1}),
    ]
    every req in bad {
        authz.allow == false with input as req
    }
}
