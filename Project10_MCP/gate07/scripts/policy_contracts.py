"""Typed policy decision boundary. No user supplied principal, action or role."""
import asyncio,hashlib,json
from pathlib import Path
from typing import Literal
import httpx
from pydantic import Field,ValidationError
from p10_mcp.contracts import Strict,Operation,Kingdom,RequestID,parse_arguments
from oauth_contracts import Principal,Directory,tls

OPA_HOST="opa-pdp.p10-policy-system.svc.cluster.local"
PDP_CLIENT="mcp-policy-client.p10-mcp.svc.cluster.local"
OPA_URL="https://"+OPA_HOST+":8443/v1/data/project10/authz/decision"
OPA_VERSION="1.22.4"
Digest=str
class Resource(Strict):
    kingdom:Kingdom
    kind:Literal["kingdom","note","service"]
    target:Literal["status","services","mission","cargo","api","worker"]
class Grant(Strict):
    client_id:Literal["p10-agent","p10-other"]
    tool:Operation
    resource:Resource
class Catalog(Strict):
    revision:str=Field(pattern=r"^[a-f0-9]{64}$")
    principals:list[Principal]
    grants:list[Grant]
    def checked(self):
        Directory(principals=self.principals).checked()
        data=self.model_dump(exclude={"revision"})
        if self.revision!=digest(data):raise ValueError("Catalog revision mismatch")
        return self
def digest(data):
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(",",":")).encode()).hexdigest()
def make_catalog(directory,grants):
    data={"principals":directory.model_dump()["principals"],"grants":[Grant.model_validate(g).model_dump() for g in grants]}
    return Catalog.model_validate({**data,"revision":digest(data)}).checked()
class PolicyInput(Strict):
    request_id:RequestID
    principal:Principal
    tool:Operation
    resource:Resource
    @classmethod
    def from_call(cls,request_id,principal,tool,arguments):
        a=parse_arguments(tool,arguments)
        kind,target={
            "get_kingdom_status":("kingdom","status"),
            "list_kingdom_services":("kingdom","services"),
            "read_kingdom_data":("note",getattr(a,"key",None)),
            "write_kingdom_data":("note",getattr(a,"key",None)),
            "request_kingdom_restart":("service",getattr(a,"service",None)),
        }[tool]
        return cls(request_id=request_id,principal=principal,tool=tool,resource=Resource(kingdom=a.kingdom,kind=kind,target=target)),a.model_dump()
class Decision(Strict):
    allow:bool
    revision:str=Field(pattern=r"^[a-f0-9]{64}$")
    request_id:RequestID
class Envelope(Strict):
    result:Decision
class PDP:
    def __init__(self,revision,ctx=None,transport=None):
        self.revision=revision;self.ctx=ctx;self.transport=transport
    @classmethod
    def from_files(cls,public,cert,key):
        p=Path(public)
        catalog=Catalog.model_validate_json((p/"catalog.json").read_bytes()).checked()
        ctx=tls(p/"root.crt");ctx.load_cert_chain(cert,key)
        return cls(catalog.revision,ctx)
    async def evaluate(self,query):
        # Only a bounded response from the authenticated, fixed PDP can grant.
        try:
            async with asyncio.timeout(4):
                async with httpx.AsyncClient(verify=self.ctx or True,transport=self.transport,trust_env=False,
                      follow_redirects=False,timeout=httpx.Timeout(2,connect=2)) as c:
                    async with c.stream("POST",OPA_URL,json={"input":query.model_dump()}) as r:
                        r.raise_for_status()
                        body=bytearray()
                        async for chunk in r.aiter_bytes():
                            if len(body)+len(chunk)>8192:return False,"pdp_invalid_response"
                            body.extend(chunk)
        except (httpx.HTTPError,TimeoutError):return False,"pdp_unavailable"
        try:
            # Reject duplicate JSON keys instead of silently choosing one.
            def unique(pairs):
                d={}
                for k,v in pairs:
                    if k in d:raise ValueError("Duplicate JSON key")
                    d[k]=v
                return d
            result=Envelope.model_validate(json.loads(body,object_pairs_hook=unique)).result
            if result.request_id!=query.request_id or result.revision!=self.revision:raise ValueError("PDP binding")
        except (ValueError,ValidationError,UnicodeError):return False,"pdp_invalid_response"
        return (True,"explicit_grant") if result.allow is True else (False,"default_deny")
