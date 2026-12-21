"""Allowlisted routes and a single explicit call per invocation."""
import json
import uuid
import httpx
from pydantic import ValidationError
from .audit import emit
from .contracts import BackendRequest, INPUTS, parse_arguments, parse_receipt

BACKEND_URLS={
    "falcon":"http://falcon.p10-falcon.svc.cluster.local:8080/operation",
    "lindworm":"http://lindworm.p10-lindworm.svc.cluster.local:8080/operation",
}
MAX_RESPONSE=16_384

class DispatchError(Exception):
    def __init__(self, code, request_id):
        self.code=code
        self.request_id=request_id
        super().__init__(code)

class Dispatcher:
    """Injected client/routes only for controlled local tests, never tool arguments."""
    def __init__(self, routes=None, transport=None):
        self.routes=dict(BACKEND_URLS if routes is None else routes)
        if set(self.routes)!={"falcon","lindworm"}:
            raise ValueError("must provide exactly the two kingdom routes")
        self.transport=transport

    async def call(self, operation, arguments):
        request_id=str(uuid.uuid4())
        if operation not in INPUTS:
            emit("tool_decision",request_id,"unknown","unknown","rejected","unknown_tool")
            raise DispatchError("UNKNOWN_TOOL",request_id)
        try:
            args=parse_arguments(operation,arguments)
        except (ValueError,ValidationError):
            emit("tool_decision",request_id,operation,"unknown","rejected","invalid_arguments")
            raise DispatchError("INVALID_ARGUMENTS",request_id) from None
        kingdom=args.kingdom
        envelope=BackendRequest(request_id=request_id,operation=operation,arguments=args.model_dump())
        emit("tool_dispatch",request_id,operation,kingdom,"attempt","gate02_simulation_only")
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(5.0,connect=2.0),
                    transport=self.transport,follow_redirects=False,trust_env=False) as client:
                async with client.stream("POST",self.routes[kingdom],json=envelope.model_dump(mode="json")) as response:
                    response.raise_for_status()
                    body=bytearray()
                    async for chunk in response.aiter_bytes():
                        if len(body)+len(chunk)>MAX_RESPONSE:
                            raise ValueError("response limit")
                        body.extend(chunk)
            receipt=parse_receipt(json.loads(body))
            if (receipt.request_id,receipt.kingdom,receipt.operation)!=(request_id,kingdom,operation):
                raise ValueError("receipt mismatch")
        except (httpx.HTTPError,ValueError,ValidationError):
            emit("tool_decision",request_id,operation,kingdom,"error","backend_unavailable_or_invalid")
            # The backend may have processed the simulation; never automatically retry.
            raise DispatchError("BACKEND_ERROR",request_id) from None
        emit("tool_decision",request_id,operation,kingdom,"success","validated_receipt")
        return receipt
