"""Trusted-boundary interface. No identity header is trusted by deployed Gate 07."""
from typing import Protocol
from fastapi import Request
from .schemas import Identity
from .routing import RequestRejected

class IdentityResolver(Protocol):
    async def resolve(self,request:Request)->Identity: ...

class LockedIdentity:
    async def resolve(self,request):
        raise RequestRejected(503,"identity_boundary_unavailable")

def parse_trusted_kong_identity(headers,*,peer_verified:bool):
    """Only call AFTER separately verifying trusted gateway transport/peer.
    Header syntax, ClusterIP and client address alone do not establish trust.
    Gate 07 runtime never calls this helper; Gate 09 owns real trust integration.
    """
    if peer_verified is not True:
        raise RequestRejected(401,"untrusted_identity")
    names=headers.getlist("x-consumer-username")
    ids=headers.getlist("x-consumer-id")
    if len(names)!=1 or len(ids)!=1 or headers.getlist("x-anonymous-consumer"):
        raise RequestRejected(401,"invalid_identity")
    try:
        return Identity(principal=names[0],consumer_id=ids[0])
    except (TypeError,ValueError):
        raise RequestRejected(401,"invalid_identity") from None
