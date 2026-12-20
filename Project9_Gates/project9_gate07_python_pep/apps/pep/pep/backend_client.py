"""Gate 07 fixed dispatch contract. Actual transport is Gate 08."""
from dataclasses import dataclass
from typing import Protocol
from .schemas import BackendReceipt,Route,strict_json,ContractError
@dataclass(frozen=True)
class BackendReply:
    status:int
    body:bytes
class BackendClient(Protocol):
    async def execute(self,route:Route,trace_id:str)->BackendReply: ...
class BackendUnavailable(Exception): pass
class LockedBackend:
    async def execute(self,route,trace_id): raise BackendUnavailable("Transport is not wired")

def verified_receipt(reply,route,trace_id):
    if type(reply) is not BackendReply or type(reply.status) is not int or reply.status!=200:
        raise ContractError("Unexpected backend status")
    r=BackendReceipt.model_validate(strict_json(reply.body),strict=True)
    if (r.trace_id,r.resource,r.operation)!=(trace_id,route.resource,route.operation):
        raise ContractError("Receipt correlation failed")
    return r
