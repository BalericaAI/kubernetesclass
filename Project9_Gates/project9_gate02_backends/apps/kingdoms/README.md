# Kingdoms API — Falcon and Lindworm

One service implementation, two workload identities. The API is intentionally small and holds no production state. Read the [Gate 02 walkthrough](../../gates/gate02-backends/README.md) before building/deploying.

| Module | Responsibility |
|---|---|
| config.py | Validate runtime identity, port and instance UID |
| schemas.py | Strict Pydantic event and response contract |
| operations.py | Explicitly allow-listed simulated operations |
| telemetry.py | Structured execution receipt to stdout |
| main.py | FastAPI routes, request/trace checks, health and server startup |

```text
HTTP request -> exact route/request validation -> operation -> Pydantic receipt
                                                          |-> response
                                                          +-> stdout JSON
```

Falcon uses `KINGDOM=falcon` and `PORT=12000`. Lindworm uses `KINGDOM=lindworm` and `PORT=3653`. `POD_UID` is set by the Downward API. A local runtime without it generates an instance UUID; the live checker specifically validates the Kubernetes-provided UID.

From the project root, after installing test dependencies in a virtual environment:

```bash
cd apps/kingdoms
KINGDOM=falcon PORT=12000 python -m kingdoms.main
```

Use local test data only, and only in a private controlled development environment (the development server binds all interfaces within its environment). The README's internal probe is the actual Gate validation path.

A successful operation returns a JSON receipt with schema version, event UUID, trace UUID, UTC timestamp, source, event type, resource, operation, backend instance UID, execution outcome, simulated flag and effect. For example, a simulated write on Falcon produces a unique event identifying Falcon's specific instance, operation `write`, outcome `success`, simulated `true`, and effect `none`. It does not change an external system. Health requests do not produce execution receipts. Invalid requests return errors without emitting an execution receipt.

The app accepts no customer parameters and uses no Kubernetes API, database, LLM or cloud API. It has no JWT authentication or policy enforcement; placing these backends behind a trusted PEP and network controls is essential in later Gates. A direct call is not proof of authorization. Do not reuse this educational app as a real control-plane application.
