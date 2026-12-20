package kingdoms.authz_test

import rego.v1
import data.kingdoms.authz

# Independent approval fixture; never import policy grants or permissions as the oracle.
methods := {"read": "GET", "status": "GET", "write": "POST", "restart": "POST", "delete": "DELETE"}

request(p, r, o) := {"schema_version": "1", "trace_id": "12345678-1234-4234-8234-123456789abc", "principal": p, "resource": r, "operation": o, "method": methods[o]}

test_matrix_shape if {
    count(data.gate06_expected) == 40
    count({[row[0], row[1], row[2]] | some row in data.gate06_expected}) == 40
    count([row | some row in data.gate06_expected; row[3] == true]) == 18
    count([row | some row in data.gate06_expected; row[3] == false]) == 22
    count(data.gate06_revoked_expected) == 40
    count([row | some row in data.gate06_revoked_expected; row[3] == true]) == 16
    count([row | some row in data.gate06_revoked_expected; row[3] == false]) == 24
    count(data.gate06_test_expected) == 40
    count({[row[0], row[1], row[2]] | some row in data.gate06_revoked_expected}) == 40
}

test_all_forty_decisions if {
    every row in data.gate06_test_expected {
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

test_revoke_only_one_scope if {
    base := data.gate06_base_iam
    revoked := data.gate06_revoked_iam
    restored := data.gate06_restored_iam
    every row in data.gate06_expected {
        req := request(row[0], row[1], row[2])
        authz.allow == row[3] with input as req with data.iam as base
        authz.allow == row[3] with input as req with data.iam as restored
    }
    every row in data.gate06_revoked_expected {
        req := request(row[0], row[1], row[2])
        authz.allow == row[3] with input as req with data.iam as revoked
    }
}

test_invalid_iam_deny_all if {
    req := request("chewbacca", "falcon", "read")
    good := data.gate06_base_iam
    bad := [
        null, {}, [],
        object.union(good, {"schema_version": "2"}),
        object.union(good, {"data_version": "1"}),
        object.union(good, {"data_version": 0}),
        object.union(good, {"bindings": {"chewbacca": {"falcon": "admin"}}}),
        object.union(good, {"bindings": {"chewbacca": {"falcon": "operator", "*": "operator"}}}),
        object.union(good, {"bindings": {"chewbacca": {"falcon": "operator"}, "invalid principal": {}}}),
        object.union(good, {"extra": true}),
    ]
    every doc in bad {
        authz.allow == false with input as req with data.iam as doc
    }
}
