package system.authz_test

import rego.v1
import data.system.authz

envelope_path := ["v1", "data", "kingdoms", "authz", "decision"]

test_gate08_exact_post if {
    authz.allow == true with input as {"method": "POST", "path": envelope_path, "identity": fixture_token, "params": {}} with data.runtime_api.token_sha256 as fixture_digest
}

test_gate08_unauthenticated if {
    authz.allow == false with input as {"method": "POST", "path": envelope_path, "params": {}} with data.runtime_api.token_sha256 as fixture_digest
}

test_gate08_no_query_or_mutations if {
    authz.allow == false with input as {"method": "POST", "path": envelope_path, "identity": fixture_token, "params": {"explain": ["full"]}} with data.runtime_api.token_sha256 as fixture_digest
    every method in ["GET", "PUT", "PATCH", "DELETE"] {
        authz.allow == false with input as {"method": method, "path": envelope_path, "identity": fixture_token, "params": {}} with data.runtime_api.token_sha256 as fixture_digest
    }
}
