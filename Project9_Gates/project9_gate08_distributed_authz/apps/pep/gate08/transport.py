"""Bounded HTTP adapters. Production-facing requests remain locked at Gate 08."""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
import hashlib, json, re, ssl, os
import httpx
from pydantic import StrictBool
from pep.schemas import StrictModel, Revision, CanonicalUUID, strict_json, ContractError
from pep.config import Settings, routes_path
from pep.policy_client import PolicyReply
from pep.backend_client import BackendReply
from pep.routing import load_routes

ENVELOPE="/v1/data/kingdoms/authz/decision"
LIMIT=8192
CREDENTIAL=Path("/run/pep-decision")
class Document(StrictModel):
    allow: StrictBool
    revision: Revision
    trace_id: CanonicalUUID
class Envelope(StrictModel):
    result: Document

@dataclass(frozen=True)
class TransportConfig:
    domain:str
    revision:str
    ca_sha256:str
    credential_dir:Path=CREDENTIAL
    def __post_init__(self):
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*",self.domain) or len(self.domain)>100:
            raise ValueError("Invalid cluster DNS domain")
        Settings(self.revision)
        if not re.fullmatch(r"[0-9a-f]{64}",self.ca_sha256): raise ValueError("Invalid CA hash")
    @classmethod
    def from_env(cls):
        return cls(os.environ["CLUSTER_DOMAIN"],os.environ["EXPECTED_POLICY_REVISION"],os.environ["OPA_CA_SHA256"])
    @property
    def opa_url(self): return f"https://opa-runtime-service.policy-system.svc.{self.domain}:8181"
    def credential(self):
        ca=self.credential_dir/"ca.crt"; token_path=self.credential_dir/"token"
        raw=ca.read_bytes()
        if len(raw)>65536 or hashlib.sha256(raw).hexdigest()!=self.ca_sha256: raise ValueError("CA mismatch")
        token=token_path.read_text().strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{43,128}",token): raise ValueError("Invalid decision token")
        ctx=ssl.create_default_context(cafile=str(ca))
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        return ctx,token

def client(*,verify=True,timeout=2.0):
    return httpx.AsyncClient(verify=verify,trust_env=False,follow_redirects=False,
        timeout=httpx.Timeout(timeout,connect=min(1.0,timeout),pool=min(0.5,timeout)),
        limits=httpx.Limits(max_connections=8,max_keepalive_connections=4,keepalive_expiry=10),
        headers={"Accept":"application/json","Accept-Encoding":"identity"},transport=None)

async def bounded(c,method,url,**kwargs):
    async with c.stream(method,url,**kwargs) as r:
        if r.status_code!=200: return r.status_code,b""
        if r.headers.get("content-encoding","identity").lower()!="identity": raise ContractError("Unexpected compression")
        if r.headers.get("content-type","").split(";")[0].strip().lower()!="application/json": raise ContractError("Expected JSON")
        body=bytearray()
        async for chunk in r.aiter_bytes(chunk_size=1024):
            body.extend(chunk)
            if len(body)>LIMIT: raise ContractError("Excessive response")
        return r.status_code,bytes(body)

class HttpPolicy:
    def __init__(self,c,config,token):
        self.c=c; self.config=config; self.token=token
    async def decide(self,data):
        status,raw=await bounded(self.c,"POST",self.config.opa_url+ENVELOPE,
            headers={"Authorization":"Bearer "+self.token},json={"input":data.model_dump(mode="json")})
        if status!=200: return PolicyReply(status,b"",None)
        doc=Envelope.model_validate(strict_json(raw),strict=True).result
        if doc.trace_id!=data.trace_id or doc.revision!=self.config.revision: raise ContractError("Decision provenance mismatch")
        # Normalize into the Gate 07 strict Boolean interface only AFTER envelope validation.
        return PolicyReply(200,json.dumps({"result":doc.allow}).encode(),doc.revision)

class HttpBackend:
    def __init__(self,c,domain,routes):
        self.c=c; self.domain=domain; self.routes=routes
    async def execute(self,route,trace_id):
        if self.routes.get((route.method,route.path))!=route: raise ContractError("Unreviewed destination")
        url=f"http://{route.backend_service}.{route.resource}.svc.{self.domain}:{route.backend_port}{route.backend_path}"
        status,raw=await bounded(self.c,route.method,url,headers={"X-Trace-ID":trace_id})
        return BackendReply(status,raw)
