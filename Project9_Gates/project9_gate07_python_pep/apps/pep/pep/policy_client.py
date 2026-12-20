"""Gate 07 policy adapter contract and strict decision interpretation.
Gate 08 implements real bounded HTTPS transport. No network or mock allow here.
"""
from dataclasses import dataclass
from typing import Protocol
from .schemas import PolicyInput,OPAResult,strict_json,ContractError

@dataclass(frozen=True)
class PolicyReply:
    status: int
    body: bytes
    verified_revision: str|None
class PolicyClient(Protocol):
    async def decide(self,data:PolicyInput)->PolicyReply: ...
class PolicyUnavailable(Exception): pass
class LockedPolicy:
    async def decide(self,data): raise PolicyUnavailable("Transport is not wired")

def decision(reply,expected_revision):
    if type(reply) is not PolicyReply or type(reply.status) is not int or reply.status!=200:
        raise ContractError("Non-success decision response")
    # Revision must be separate verified provenance from the adapter, never
    # derived from user input or claimed by a Boolean OPA response.
    if type(reply.verified_revision) is not str or reply.verified_revision!=expected_revision:
        raise ContractError("Expected verified policy revision not established")
    return OPAResult.model_validate(strict_json(reply.body),strict=True).result
