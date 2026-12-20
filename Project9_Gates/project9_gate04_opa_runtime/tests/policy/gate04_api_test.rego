package system.authz_test

import rego.v1
import data.system.authz

# A synthetic unit-test credential, never a deployment secret.
fixture_token := "gate04-test-only-not-a-deployment-token"
fixture_digest := crypto.sha256(fixture_token)
decision_path := ["v1", "data", "kingdoms", "authz", "allow"]
revision_path := ["v1", "data", "release", "revision"]

test_health_without_token if {
    authz.allow == true with input as {"method": "GET", "path": ["health"], "params": {}}
}

test_valid_decision_client if {
    authz.allow == true with input as {"method": "POST", "path": decision_path, "identity": fixture_token, "params": {}} with data.runtime_api.token_sha256 as fixture_digest
}

test_revision_read if {
    authz.allow == true with input as {"method": "GET", "path": revision_path, "identity": fixture_token, "params": {}} with data.runtime_api.token_sha256 as fixture_digest
}

test_missing_token_denied if {
    authz.allow == false with input as {"method": "POST", "path": decision_path, "params": {}} with data.runtime_api.token_sha256 as fixture_digest
}

test_wrong_token_denied if {
    authz.allow == false with input as {"method": "POST", "path": decision_path, "identity": "invalid", "params": {}} with data.runtime_api.token_sha256 as fixture_digest
}

test_diagnostic_query_denied if {
    authz.allow == false with input as {"method": "POST", "path": decision_path, "identity": fixture_token, "params": {"explain": ["full"]}} with data.runtime_api.token_sha256 as fixture_digest
}

test_wrong_methods_denied if {
    every method in ["GET", "PUT", "PATCH", "DELETE"] {
        authz.allow == false with input as {"method": method, "path": decision_path, "identity": fixture_token, "params": {}} with data.runtime_api.token_sha256 as fixture_digest
    }
}

test_management_paths_denied if {
    every method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
        every path in [["v1", "policies"], ["v1", "policies", "gate04_canary"], ["v1", "data"], ["v1", "data", "gate04_canary"], ["v1", "query"], ["v1", "compile"], ["metrics"]] {
            authz.allow == false with input as {"method": method, "path": path, "identity": fixture_token, "params": {}} with data.runtime_api.token_sha256 as fixture_digest
        }
    }
}
