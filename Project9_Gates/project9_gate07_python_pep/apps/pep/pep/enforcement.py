"""The deterministic gate: only explicit verified Boolean true permits one dispatch."""
from dataclasses import dataclass
import anyio
from .schemas import PolicyInput,Route,Identity,BackendReceipt
from .policy_client import decision
from .backend_client import verified_receipt
from .telemetry import make_event
@dataclass(frozen=True)
class Outcome:
    status:int
    code:str
    receipt:BackendReceipt|None=None
async def enforce(route:Route,identity:Identity,trace_id,settings,policy,backend,sink):
    # The route was validated against an immutable registry and identity was
    # supplied by a trusted resolver; no body or caller role is accepted here.
    data=PolicyInput(schema_version="1",trace_id=trace_id,principal=identity.principal,
                     resource=route.resource,operation=route.operation,method=route.method)
    fields=dict(principal=data.principal,resource=data.resource,operation=data.operation)
    try:
        with anyio.fail_after(settings.policy_timeout):
            reply=await policy.decide(data)
        allowed=decision(reply,settings.expected_revision)
    except Exception:
        sink(make_event(trace_id,"authorization_decision","policy_unavailable",decision="indeterminate",http_status=503,**fields))
        return Outcome(503,"policy_unavailable")
    if allowed is not True:
        sink(make_event(trace_id,"authorization_decision","scope_denied",decision="deny",
                        policy_revision=reply.verified_revision,http_status=403,**fields))
        return Outcome(403,"scope_denied")
    sink(make_event(trace_id,"authorization_decision","explicit_allow",decision="allow",policy_revision=reply.verified_revision,**fields))
    # Single invocation site, only after explicit allow. No retry.
    try:
        with anyio.fail_after(settings.backend_timeout):
            response=await backend.execute(route,trace_id)
        receipt=verified_receipt(response,route,trace_id)
    except TimeoutError:
        sink(make_event(trace_id,"execution_outcome","backend_timeout",execution_outcome="unknown",
                        policy_revision=reply.verified_revision,http_status=504,**fields))
        return Outcome(504,"backend_timeout")
    except Exception:
        sink(make_event(trace_id,"execution_outcome","backend_failed",execution_outcome="unknown",
                        policy_revision=reply.verified_revision,http_status=502,**fields))
        return Outcome(502,"backend_failed")
    sink(make_event(trace_id,"execution_outcome","backend_success",execution_outcome="success",
                    backend_event_id=receipt.event_id,policy_revision=reply.verified_revision,http_status=200,**fields))
    return Outcome(200,"success",receipt)
