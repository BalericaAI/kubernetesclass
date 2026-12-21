"""Real Keycloak client-credentials tokens, real gateway requests and MCP SDK tools."""
import asyncio,time,json,re,uuid,sys,socket,logging
from pathlib import Path
from datetime import timedelta
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from p10_mcp.contracts import INPUTS,parse_receipt
from gateway_contracts import GATEWAY,URL,SDK_VERSION,PROTOCOL,MCP_HOST,loadcrt,fingerprint
from gateway_probe import tls_context,tcp_denied,raw_request
from oauth_contracts import *
PUBLIC=Path("/public")
SPOOF={"X-P10-Client-Identity":OTHER,"X-P10-Client-Serial":"DEAD","X-P10-Client-Cert-SHA256":"0"*64,"X-P10-Gateway-Request-ID":"f"*32}
NEG={"missing-token":(401,"missing_token"),"malformed-token":(401,"malformed_token"),
     "bad-signature":(401,"bad_signature"),"wrong-audience":(401,"wrong_audience"),
     "missing-scope":(403,"missing_scope"),"certificate-token-mismatch":(403,"certificate_token_mismatch"),
     "expired-token":(401,"expired_token")}
def get_token(c,client,secret,scope=None):
    data={"grant_type":"client_credentials","client_id":client,"client_secret":secret}
    if scope:data["scope"]=scope
    r=c.post(ISSUER+"/protocol/openid-connect/token",data=data)
    if r.status_code!=200:raise ValueError("Token acquisition failed")
    j=r.json()
    if j.get("token_type","").lower()!="bearer" or not isinstance(j.get("access_token"),str):raise ValueError("Token response")
    return j["access_token"]
def negative(c,case,bearer):
    probe=uuid.uuid4().hex
    hs={"X-P10-Probe-ID":probe,"Accept":"application/json, text/event-stream","MCP-Protocol-Version":PROTOCOL,
        "Content-Type":"application/json",**SPOOF}
    if bearer is not None:hs["Authorization"]="Bearer "+bearer
    r=c.post(URL,headers=hs,json={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_kingdom_status","arguments":{"kingdom":"falcon"}}})
    gid=r.headers.get("X-P10-Gateway-Request-ID")
    expect,_=NEG[case]
    if r.status_code!=expect or r.json().get("error")!="oauth_denied" or not gid or not re.fullmatch(r"[a-f0-9]{32}",gid) or gid=="f"*32:
        raise ValueError("Unexpected denial outcome")
    return {"probe_id":probe,"gateway_request_id":gid,"status":r.status_code}
async def sdk(ctx,token,spoof):
    probe=uuid.uuid4().hex;calls={}
    async def hook(resp):
        try:b=json.loads(resp.request.content)
        except (ValueError,httpx.RequestNotRead):return
        if not isinstance(b,dict) or b.get("method")!="tools/call":return
        gid=resp.headers.get("X-P10-Gateway-Request-ID");k=b["params"]["arguments"]["kingdom"]
        if resp.status_code!=200 or not gid or not re.fullmatch(r"[a-f0-9]{32}",gid) or gid=="f"*32 or k in calls:raise ValueError("Trace")
        calls[k]=gid
    hs={"Authorization":"Bearer "+token,"X-P10-Probe-ID":probe,**(SPOOF if spoof else {})}
    async with httpx.AsyncClient(verify=ctx,trust_env=False,follow_redirects=False,timeout=8,
         limits=httpx.Limits(max_keepalive_connections=0),headers=hs,event_hooks={"response":[hook]}) as c:
        async with streamable_http_client(URL,http_client=c,terminate_on_close=False) as (read,write,sid):
            async with ClientSession(read,write,read_timeout_seconds=timedelta(seconds=8)) as s:
                init=await s.initialize()
                if init.protocolVersion!=PROTOCOL or init.serverInfo.name!="project10-kingdoms" or sid() is not None:raise ValueError("MCP initialization")
                if {x.name for x in (await s.list_tools()).tools}!=set(INPUTS):raise ValueError("Tool discovery")
                traces=[]
                for k in ("falcon","lindworm"):
                    r=await s.call_tool("get_kingdom_status",{"kingdom":k})
                    if r.isError or r.structuredContent is None:raise ValueError("Tool error")
                    receipt=parse_receipt(r.structuredContent)
                    if receipt.operation!="get_kingdom_status" or receipt.kingdom!=k or receipt.data.state!="healthy-simulation":raise ValueError("Receipt")
                    traces.append({"gateway_request_id":calls[k],"request_id":receipt.request_id,"kingdom":k,"operation":receipt.operation})
    return {"probe_id":probe,"protocol":PROTOCOL,"sdk":SDK_VERSION,"traces":traces,"spoof":spoof}
def run(mode):
    from importlib.metadata import version
    if version("mcp")!=SDK_VERSION:raise ValueError("SDK version")
    verifier=load_verifier(PUBLIC)
    creds=json.loads(Path("/credentials/clients.json").read_bytes())
    ctx=tls_context(PUBLIC/"root.crt","/client/tls.crt","/client/tls.key")
    gw_hash=fingerprint(loadcrt(PUBLIC/"gateway.crt"))
    def pin(host,port,ssl_ctx,cert):
        with socket.create_connection((host,port),timeout=5) as raw:
            with ssl_ctx.wrap_socket(raw,server_hostname=host) as conn:
                if conn.version()!="TLSv1.3" or hashlib.sha256(conn.getpeercert(binary_form=True)).hexdigest()!=cert:raise ValueError("Server pin")
    pin(GATEWAY,443,ctx,gw_hash)
    pin(KC_HOST,8443,tls(PUBLIC/"root.crt"),fingerprint(loadcrt(PUBLIC/"keycloak.crt")))
    report={"probe":"gate06-"+mode,"scope":"live","status":"FAIL","jwks_sha256":verifier.jwks_sha256,"checks":{},"cases":{},
            "gateway_sha256":gw_hash,"keycloak_sha256":fingerprint(loadcrt(PUBLIC/"keycloak.crt"))}
    with httpx.Client(verify=tls(PUBLIC/"root.crt"),trust_env=False,follow_redirects=False,timeout=8) as idp, httpx.Client(verify=ctx,trust_env=False,follow_redirects=False,timeout=8) as c:
        def token(client,scope=None):return get_token(idp,client,creds[client],scope)
        good=token("p10-agent",SCOPE)
        claims=verifier.claims(good)
        verifier.authorize(good,CLIENT) # Confirms actual Keycloak subject matches explicit import; never learn from token.
        report["cases"]["sdk"]=asyncio.run(asyncio.wait_for(sdk(ctx,good,mode=="exercise"),timeout=40))
        report["checks"]["sdk"]="PASS"
        if mode=="exercise":
            other=token("p10-other",SCOPE);verifier.authorize(other,OTHER)
            enroll=token("p10-enroll","enrollment.request");verifier.claims(enroll,ENROLL_AUD)
            no_scope=token("p10-agent");verifier.claims(no_scope)
            fresh=token("p10-agent",SCOPE)
            parts=fresh.split(".");parts[2]=("A" if parts[2][0]!="A" else "B")+parts[2][1:]
            for case,b in (("missing-token",None),("malformed-token","not-a-jwt"),("bad-signature",".".join(parts)),
                           ("wrong-audience",enroll),("missing-scope",no_scope),("certificate-token-mismatch",other)):
                report["cases"][case]=negative(c,case,b);report["checks"][case]="PASS"
            # Valid bearer alone cannot bypass mandatory edge mTLS.
            probe=uuid.uuid4().hex
            no_cert=raw_request(tls(PUBLIC/"root.crt"),probe,gw_hash,extra={"Authorization":"Bearer "+fresh})
            if not (no_cert.get("kind")=="HTTP" and no_cert.get("status")==403 and no_cert.get("error")=="client_certificate_required"):
                raise ValueError("No-certificate denial not explicit")
            report["cases"]["token-without-cert"]=no_cert;report["checks"]["token-without-cert"]="PASS"
            delay=max(0,claims["exp"]-time.time()+2)
            if delay>62:raise ValueError("Expiry window")
            time.sleep(delay)
            report["cases"]["expired-token"]=negative(c,"expired-token",good);report["checks"]["expired-token"]="PASS"
        if not tcp_denied(MCP_HOST,8443):raise ValueError("Direct network path not denied")
        report["checks"]["direct-network-denied"]="PASS"
    report["status"]="PASS";return report
if __name__=="__main__":
    for log in ("httpx","httpcore","mcp"):logging.getLogger(log).setLevel(logging.CRITICAL)
    mode=sys.argv[1] if len(sys.argv)==2 else ""
    try:
        if mode not in ("exercise","after"):raise ValueError()
        r=run(mode)
    except Exception as exc:r={"probe":"gate06-"+mode,"scope":"live","status":"FAIL","error":type(exc).__name__}
    print(json.dumps(r,separators=(",",":")),flush=True);sys.exit(0 if r["status"]=="PASS" else 1)
