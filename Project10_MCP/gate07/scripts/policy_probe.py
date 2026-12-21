"""Actual OAuth + mTLS + MCP SDK tool calls. No token or tool payload in output."""
import asyncio,json,re,sys,uuid,logging
from datetime import timedelta
from pathlib import Path
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from p10_mcp.contracts import INPUTS,parse_receipt
from oauth_contracts import *
from gateway_contracts import URL,GATEWAY,MCP_HOST,PROTOCOL,SDK_VERSION,loadcrt,fingerprint
from gateway_probe import tls_context,tcp_denied
from oauth_probe import get_token,negative,SPOOF
from matrix_contract import cases
from policy_contracts import Catalog,OPA_HOST
PUBLIC=Path("/public")
async def one(ctx,token,actor,tool,args,expect):
    probe=uuid.uuid4().hex;gids=[]
    async def hook(r):
        try:b=json.loads(r.request.content)
        except (ValueError,httpx.RequestNotRead):return
        if b.get("method")!="tools/call":return
        gid=r.headers.get("X-P10-Gateway-Request-ID","")
        if r.status_code!=200 or not re.fullmatch("[a-f0-9]{32}",gid) or gid=="f"*32:raise ValueError("Gateway trace")
        gids.append(gid)
    async with httpx.AsyncClient(verify=ctx,trust_env=False,follow_redirects=False,timeout=12,headers={"Authorization":"Bearer "+token,"X-P10-Probe-ID":probe,**SPOOF},
            limits=httpx.Limits(max_keepalive_connections=0),event_hooks={"response":[hook]}) as c:
        async with streamable_http_client(URL,http_client=c,terminate_on_close=False) as (read,write,sid):
            async with ClientSession(read,write,read_timeout_seconds=timedelta(seconds=12)) as s:
                init=await s.initialize()
                if init.protocolVersion!=PROTOCOL or init.serverInfo.name!="project10-kingdoms" or sid() is not None:raise ValueError("Initialization")
                if {t.name for t in (await s.list_tools()).tools}!=set(INPUTS):raise ValueError("Discovery")
                r=await s.call_tool(tool,args)
    if len(gids)!=1:raise ValueError("Missing unique gateway ID")
    result={"actor":actor,"tool":tool,"kingdom":args["kingdom"],"target":args.get("key",args.get("service","status" if tool.startswith("get_") else "services")),
            "expected":expect,"gateway_request_id":gids[0],"probe_id":probe}
    if expect=="allow":
        if r.isError or not r.structuredContent:raise ValueError("Unexpected tool error")
        rec=parse_receipt(r.structuredContent)
        if rec.kingdom!=args["kingdom"] or rec.operation!=tool:raise ValueError("Receipt mismatch")
        result["receipt_id"]=rec.request_id
    else:
        code="POLICY_DENIED" if expect=="default_deny" else "POLICY_UNAVAILABLE"
        m=re.fullmatch(code+r"; request_id=([a-f0-9-]{36})",r.content[0].text) if r.isError and len(r.content)==1 and getattr(r.content[0],"type",None)=="text" else None
        if not m:raise ValueError("Incorrect deny result")
        result["decision_id"]=m.group(1)
    return result
def run(mode):
    from importlib.metadata import version
    if version("mcp")!=SDK_VERSION:raise ValueError("SDK version")
    catalog=Catalog.model_validate_json((PUBLIC/"catalog.json").read_bytes()).checked()
    verifier=load_verifier(PUBLIC);creds=json.loads(Path("/credentials/clients.json").read_bytes())
    ctxs={a:tls_context(PUBLIC/"root.crt",d+"/tls.crt",d+"/tls.key") for a,d in (("p10-agent","/client"),("p10-other","/other"))}
    traces=[];mismatch=None
    with httpx.Client(verify=tls(PUBLIC/"root.crt"),trust_env=False,follow_redirects=False,timeout=8) as issuer:
        for actor,tool,args,expect in cases(mode):
            token=get_token(issuer,actor,creds[actor],SCOPE)
            verifier.authorize(token,CLIENT if actor=="p10-agent" else OTHER)
            traces.append(asyncio.run(asyncio.wait_for(one(ctxs[actor],token,actor,tool,args,expect),timeout=20)))
        if mode=="matrix":
            token=get_token(issuer,"p10-other",creds["p10-other"],SCOPE)
            with httpx.Client(verify=ctxs["p10-agent"],trust_env=False,timeout=8) as client:
                mismatch=negative(client,"certificate-token-mismatch",token)
    if not tcp_denied(MCP_HOST,8443) or (mode!="unavailable" and not tcp_denied(OPA_HOST,8443)):raise ValueError("Direct network not denied")
    return {"probe":"gate07-"+mode,"status":"PASS","scope":"live","revision":catalog.revision,"jwks_sha256":verifier.jwks_sha256,
            "traces":traces,"cross_identity":mismatch,"direct_network_denied":True,"opa_direct_checked":mode!="unavailable"}
if __name__=="__main__":
    for log in ("httpx","httpcore","mcp"):logging.getLogger(log).setLevel(logging.CRITICAL)
    mode=sys.argv[1] if len(sys.argv)==2 else ""
    try:
        if mode not in ("matrix","unavailable","malformed","after"):raise ValueError()
        r=run(mode)
    except Exception as exc:r={"probe":"gate07-"+mode,"scope":"live","status":"FAIL","error":type(exc).__name__}
    print(json.dumps(r,separators=(",",":")),flush=True);sys.exit(0 if r["status"]=="PASS" else 1)
