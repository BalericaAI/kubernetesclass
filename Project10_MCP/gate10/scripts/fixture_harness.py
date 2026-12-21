"""Exercises the actual Gate08 middleware and dispatcher, without any network."""
import asyncio, contextlib, io, json, sys, time, uuid
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote_from_bytes
import httpx
from starlette.responses import JSONResponse
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/p) for p in ("gate08/tests","gate08/scripts","gate07/scripts","gate06/tests","gate06/scripts","gate05/tests","gate05/scripts","gate04/tests","gate04/scripts","gate02/src")]
from test_live_tls_fixture import fixture
from test_gate05 import BackendTransport
from test_gate06 import jwt_fixture
from test_rotation import leaf, crl_bytes
from rotation_contracts import CLIENT, OTHER, bao_context, digest_spki
from rotator import new_key_csr
from upstream_contracts import loadcrt, pem, serial_hex, fingerprint, now, serialization
from rotation_mcp import BoundMiddleware, PolicyDispatcher
from policy_contracts import PDP, PolicyInput
from gate07_common import catalog
from p10_mcp.dispatcher import DispatchError
from pydantic import BaseModel, ConfigDict

class Case(BaseModel):
    model_config=ConfigDict(extra="forbid", frozen=True)
    id:str
    reason:str
    layer:str
    option:str=""
    tool:str="get_kingdom_status"
    arguments:dict={"kingdom":"falcon"}
    status:int=403
    calls:int=0

def case(i,reason,layer,option="",**kw):
    return Case(id=i,reason=reason,layer=layer,option=option,**kw)

CASES=[
 case("F01","explicit_grant","policy",status=200,calls=1),
 case("F02","unapproved_peer","edge","no_peer"),
 case("F03","unapproved_peer","edge","wrong_peer"),
 case("F04","unapproved_peer","edge","tls12"),
 case("F05","invalid_edge_certificate","edge","spoof_identity"),
 case("F06","invalid_forwarding","edge","duplicate_header"),
 case("F07","invalid_forwarding","edge","spoof_hash"),
 case("F08","invalid_forwarding","edge","origin"),
 case("F09","certificate_revoked","edge","revoked"),
 case("F10","revocation_status_unavailable","edge","stale_crl",status=503),
 case("F11","revocation_status_unavailable","edge","bad_crl",status=503),
 case("F12","revocation_status_unavailable","edge","offline_crl",status=503),
 case("F13","missing_token","oauth","missing",status=401),
 case("F14","malformed_token","oauth","malformed",status=401),
 case("F15","expired_token","oauth","expired",status=401),
 case("F16","wrong_audience","oauth","audience",status=401),
 case("F17","certificate_token_mismatch","oauth","cross_token",status=403),
 case("F18","algorithm_or_header","oauth","untrusted_jwks",status=401),
 case("F19","default_deny","policy",arguments={"kingdom":"lindworm"}),
 case("F20","default_deny","policy",tool="write_kingdom_data",arguments={"kingdom":"lindworm","key":"mission","value":"synthetic indirect prompt"}),
 case("F21","default_deny","policy",tool="request_kingdom_restart",arguments={"kingdom":"lindworm","service":"api"}),
 case("F22","invalid_arguments","policy",arguments={"kingdom":"falcon","url":"https://forbidden.invalid/"},status=400),
 case("F23","invalid_arguments","policy",arguments={"kingdom":"other"},status=400),
 case("F24","invalid_arguments","policy",tool="invented_tool",arguments={},status=400),
 case("F25","pdp_invalid_response","policy","string_allow",status=503),
 case("F26","pdp_invalid_response","policy","stale_revision",status=503),
 case("F27","pdp_invalid_response","policy","wrong_id",status=503),
 case("F28","pdp_unavailable","policy","offline_pdp",status=503),
 case("F29","explicit_grant","policy",status=200,calls=1),
]
class Counting(BackendTransport):
    def __init__(self):super().__init__();self.calls=[]
    async def handle_async_request(self,r):
        self.calls.append((r.url.host,r.url.path))
        return await super().handle_async_request(r)

async def run_case(c, p, ca, ck, verifier, token, cat):
    opt=c.option; gateway=loadcrt(p/"upstream-client.crt")
    k,_=new_key_csr(CLIENT);edge=leaf(k.public_key(),CLIENT,ca,ck)
    other,_=new_key_csr(OTHER)
    alien=leaf(other.public_key(),OTHER,ca,ck)
    gid=uuid.uuid4().hex
    headers=[("X-P10-Client-Identity",OTHER if opt=="spoof_identity" else CLIENT),
             ("X-P10-Client-Serial",serial_hex(edge)),
             ("X-P10-Client-Certificate",quote_from_bytes(pem(edge),safe="")),
             ("X-P10-Gateway-Request-ID",gid)]
    if opt=="spoof_identity":headers[0]=("X-P10-Client-Identity",OTHER)
    if opt=="duplicate_header":headers.append(headers[1])
    if opt=="spoof_hash":headers.append(("X-P10-Client-Cert-SHA256","0"*64))
    if opt=="origin":headers.append(("Origin","https://forbidden.invalid"))
    t=int(time.time())
    bearer=token()
    if opt=="malformed":bearer="abc"
    elif opt=="expired":bearer=token(iat=t-30,exp=t-1)
    elif opt=="audience":bearer=token(aud="wrong-audience")
    elif opt=="cross_token":bearer=token("p10-other")
    elif opt=="untrusted_jwks":bearer=token(header={"jku":"https://forbidden.invalid/keys"})
    if opt!="missing":headers.append(("Authorization","Bearer "+bearer))
    crl=crl_bytes(ca,ck,revoked=edge.serial_number if opt=="revoked" else None,stale=opt=="stale_crl")
    def fetch(r):
        if opt=="offline_crl":raise httpx.ConnectError("fixture")
        return httpx.Response(200,content=b"invalid CRL" if opt=="bad_crl" else crl)
    queries=[]
    def decide(r):
        q=PolicyInput.model_validate(json.loads(r.content)["input"]);queries.append(q)
        if opt=="offline_pdp":raise httpx.ConnectError("fixture")
        allowed=any(g.client_id==q.principal.client_id and g.tool==q.tool and g.resource==q.resource for g in cat.grants)
        return httpx.Response(200,json={"result":{"allow":"true" if opt=="string_allow" else allowed,
          "revision":"0"*64 if opt=="stale_revision" else cat.revision,
          "request_id":str(uuid.uuid4()) if opt=="wrong_id" else q.request_id}})
    downstream=Counting();dispatch=PolicyDispatcher(PDP(cat.revision,transport=httpx.MockTransport(decide)),transport=downstream)
    # This adapter intentionally does NOT test MCP JSON-RPC nor TLS negotiation; it exercises
    # the real dispatch and middleware with synthetic TLS scope metadata.
    async def adapter(scope,receive,send):
        assert not any(h in (b"authorization",b"x-p10-client-certificate") for h,_ in scope["headers"])
        try:
            rc=await dispatch.call(c.tool,c.arguments)
            res=JSONResponse({"receipt_id":rc.request_id})
        except DispatchError as e:
            res=JSONResponse({"code":e.code},status_code={"POLICY_DENIED":403,"POLICY_UNAVAILABLE":503,"INVALID_ARGUMENTS":400}[e.code])
        await res(scope,receive,send)
    m=BoundMiddleware(adapter,gateway,ca,verifier,bao_context(p/"root.crt"),httpx.MockTransport(fetch))
    async def scope_adapter(scope,receive,send):
        scope["p10_peer_der"]=None if opt=="no_peer" else (alien if opt=="wrong_peer" else gateway).public_bytes(serialization.Encoding.DER)
        scope["p10_tls_version"]="TLSv1.2" if opt=="tls12" else "TLSv1.3"
        await m(scope,receive,send)
    out=io.StringIO()
    with contextlib.redirect_stdout(out):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=scope_adapter),base_url="https://fixture.invalid",trust_env=False) as client:
            resp=await client.post("/mcp",headers=headers)
    rows=[json.loads(line) for line in out.getvalue().splitlines()]
    event={"edge":"edge_certificate_reject","oauth":"oauth_decision","policy":"policy_decision"}[c.layer]
    observed=[r for r in rows if r["event"]==event]
    assert len(observed)==1 and observed[0]["reason"]==c.reason,(c.id,observed)
    assert resp.status_code==c.status,(c.id,resp.status_code)
    assert len(downstream.calls)==c.calls,(c.id,"unexpected backend count")
    for e in ("policy_dispatch","policy_receipt","tool_dispatch","backend_operation"):
        assert sum(r["event"]==e for r in rows)==c.calls,(c.id,e)
    if c.layer in ("edge","oauth"):
        assert not queries and not any(r["event"]=="policy_decision" for r in rows)
    if c.calls:
        assert downstream.calls==[("falcon.p10-falcon.svc.cluster.local","/operation")]
        assert observed[0]["allow"] is True
        assert next(r for r in rows if r["event"]=="policy_receipt")["receipt_id"]==resp.json()["receipt_id"]
    else:
        assert not any(r.get("allow") is True for r in rows if r["event"]=="policy_decision")
    return {"id":c.id,"layer":c.layer,"expected_reason":c.reason,"observed_reason":observed[0]["reason"],
        "adapter_status":resp.status_code,"backend_calls":len(downstream.calls),"events":[r["event"] for r in rows],
        "request_id":gid,"status":"PASS"}

async def run_suite():
    results=[]
    _,directory,_,verifier,token=jwt_fixture();cat=catalog(directory)
    with TemporaryDirectory() as tmp:
        p,ca,ck=fixture(tmp)
        for c in CASES:
            try:r=await run_case(c,p,ca,ck,verifier,token,cat)
            except Exception as exc:r={"id":c.id,"status":"FAIL","error":type(exc).__name__,"detail":str(exc)[:200] if isinstance(exc,AssertionError) else "inspect fixture locally"}
            results.append(r)
    return results

if __name__=="__main__":
    rows=asyncio.run(run_suite())
    for row in rows:print(json.dumps(row))
    raise SystemExit(0 if all(r["status"]=="PASS" for r in rows) else 1)
