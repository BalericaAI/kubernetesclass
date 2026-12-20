# Python policy enforcement application

The runtime entrypoint is `python -m pep.main` (TCP 8080). In Gate 07 the deployment is intentionally locked. Never launch a test fixture as a service. Gate 08 and 09 introduce the real decision/dispatch adapters and trusted identity source.

| Module | Responsibility |
|---|---|
| schemas.py | Strict versioned Pydantic contracts; constrained input and receipt validation |
| routing.py | Fixed ten routes; rejects alternate encodings, methods and query/body |
| identity.py | Explicit identity provenance boundary; locked runtime |
| config.py | Expected policy revision and bounded deadlines |
| policy_client.py | Decision adapter protocol and explicit strict Boolean/revision parser |
| backend_client.py | Backend adapter protocol and matching receipt |
| enforcement.py | One dispatch site, only after verified allow; no retry |
| telemetry.py | Structured sanitized trace-correlated events |
| main.py | FastAPI ingress, health/readiness and authoritative generated trace |

The decision interface does not take a caller-selected URL or credential. The backend interface receives a validated route and generated trace. The two interfaces are testable separately and replaced by approved transport implementations only at the next gates. A configured expected revision is not a measurement of an OPA replica.

To inspect locally, install requirements-test.txt from an approved package source and run tests from the project root as instructed by Gate 07. The direct application tests use independently asserted matrix outcomes and fixture invocation counters (not real OPA calls). The real runtime exports no test resolver or fake allow policy. Review code, image provenance and dependency vulnerability results.

References:
- FastAPI testing: https://fastapi.tiangolo.com/tutorial/testing/
- OPA Data API: https://www.openpolicyagent.org/docs/rest-api#data-api
- Pydantic strict mode: https://docs.pydantic.dev/latest/concepts/strict_mode/
