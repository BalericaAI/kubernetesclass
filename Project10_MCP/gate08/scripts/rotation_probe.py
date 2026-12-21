"""Long-running finite lab workload: four genuine rotations; no generated key leaves its pod."""
import asyncio,json,sys,re,uuid,time,logging,socket
from datetime import timedelta
from pathlib import Path
from importlib.metadata import version
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from p10_mcp.contracts import INPUTS,parse_receipt
from gateway_contracts import URL,GATEWAY,SDK_VERSION,PROTOCOL,MCP_HOST
from gateway_probe import tls_context,raw_request,acceptable,tcp_denied
from oauth_contracts import ISSUER,SCOPE,CLIENT,OTHER,tls,load_verifier
from rotation_contracts import *
from rotator import AtomicStore,Signer,IssuerUnavailable
P=Path("/public")
SPOOF={"X-P10-Client-Identity":OTHER,"X-P10-Client-Serial":"DEAD","X-P10-Client-Cert-SHA256":"0"*64,
       "X-P10-Client-Certificate":"forged","X-P10-Gateway-Request-ID":"f"*32}
def emit(event,**kw):print(json.dumps({"event":event,"at":now().isoformat(),**kw},separators=(",",":")),flush=True)
def context(pair):
    return tls_context(P/"root.crt",pair/"tls.crt",pair/"tls.key")
def pin(ctx):
    with socket.create_connection((GATEWAY,443),timeout=5) as raw:
        with ctx.wrap_socket(raw,server_hostname=GATEWAY) as conn:
            require(conn.version()=="TLSv1.3" and hashlib.sha256(conn.getpeercert(binary_form=True)).hexdigest()==fingerprint(loadcrt(P/"gateway.crt")),"Gateway pin/TLS")
def get_token(actor,verifier):
    client,san,_=ACTORS[actor];secret=Path("/credentials/oauth-secret").read_text().strip()
    with httpx.Client(verify=tls(P/"root.crt"),trust_env=False,follow_redirects=False,timeout=8) as c:
        r=c.post(ISSUER+"/protocol/openid-connect/token",data={"grant_type":"client_credentials","client_id":client,"client_secret":secret,"scope":SCOPE});r.raise_for_status()
        bearer=r.json()["access_token"]
        principal=verifier.authorize(bearer,san)
        return bearer,principal
async def sdk(ctx,token,actor,include_cross):
    probe=uuid.uuid4().hex;gids={}
    async def hook(r):
        try:b=json.loads(r.request.content)
        except (ValueError,httpx.RequestNotRead):return
        if not isinstance(b,dict) or b.get("method")!="tools/call":return
        gid=r.headers.get("X-P10-Gateway-Request-ID","");k=b["params"]["arguments"]["kingdom"]
        require(r.status_code==200 and re.fullmatch("[a-f0-9]{32}",gid) and gid!="f"*32 and k not in gids,"Gateway trace")
        gids[k]=gid
    out=[]
    async with httpx.AsyncClient(verify=ctx,trust_env=False,follow_redirects=False,timeout=18,
            limits=httpx.Limits(max_keepalive_connections=0),headers={"Authorization":"Bearer "+token,"X-P10-Probe-ID":probe,**SPOOF},event_hooks={"response":[hook]}) as c:
        async with streamable_http_client(URL,http_client=c,terminate_on_close=False) as (read,write,sid):
            async with ClientSession(read,write,read_timeout_seconds=timedelta(seconds=18)) as session:
                require((await session.initialize()).protocolVersion==PROTOCOL and sid() is None,"SDK initialization")
                require({x.name for x in (await session.list_tools()).tools}==set(INPUTS),"Tool discovery")
                for k in (actor,"lindworm" if actor=="falcon" else "falcon") if include_cross else (actor,):
                    r=await session.call_tool("get_kingdom_status",{"kingdom":k})
                    if k==actor:
                        require(not r.isError and r.structuredContent is not None,"Expected allow")
                        receipt=parse_receipt(r.structuredContent)
                        require(receipt.kingdom==k and receipt.operation=="get_kingdom_status" and receipt.data.state=="healthy-simulation","Receipt")
                        out.append({"kingdom":k,"gateway_request_id":gids[k],"probe_id":probe,"receipt_id":receipt.request_id,"expected":"allow"})
                    else:
                        m=re.fullmatch(r"POLICY_DENIED; request_id=([a-f0-9-]{36})",r.content[0].text) if r.isError and len(r.content)==1 and getattr(r.content[0],"type",None)=="text" else None
                        require(m is not None,"Cross-kingdom deny")
                        out.append({"kingdom":k,"gateway_request_id":gids[k],"probe_id":probe,"decision_id":m.group(1),"expected":"deny"})
    require(len(gids)==len(out),"SDK trace inventory")
    return out
def prove(pair,actor,verifier,cross=True):
    ctx=context(pair);pin(ctx);token,p=get_token(actor,verifier)
    result=asyncio.run(asyncio.wait_for(sdk(ctx,token,actor,cross),timeout=40))
    return p.model_dump(),result
def negative(pair,actor,verifier,status,reason):
    ctx=context(pair);pin(ctx);token,_=get_token(actor,verifier);pid=uuid.uuid4().hex
    headers={"Authorization":"Bearer "+token,"X-P10-Probe-ID":pid,"Accept":"application/json, text/event-stream",
             "MCP-Protocol-Version":PROTOCOL,**SPOOF}
    with httpx.Client(verify=ctx,trust_env=False,follow_redirects=False,timeout=18) as c:
        r=c.post(URL,headers=headers,json={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_kingdom_status","arguments":{"kingdom":actor}}})
    gid=r.headers.get("X-P10-Gateway-Request-ID","")
    require(r.status_code==status and r.json()=={"error":reason} and re.fullmatch("[a-f0-9]{32}",gid) and gid!="f"*32,"Exact denial")
    return {"gateway_request_id":gid,"probe_id":pid,"status":status,"reason":reason}
def sleep_until(t):
    while (left:=t-time.monotonic())>0:time.sleep(min(left,2))
def poll_crl(issuer,ctx,predicate,timeout=85,unavailable=False):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        try:crl=asyncio.run(fetch_crl(ctx,issuer))
        except (httpx.HTTPError,TimeoutError):
            if unavailable:return
        else:
            if not unavailable and predicate(crl):return
        time.sleep(2)
    raise ValueError("CRL checkpoint timed out")
def run(actor,mode,run_id):
    require(version("mcp")==SDK_VERSION and actor in ACTORS and mode in ("rotate","recover"),"Probe arguments")
    root=loadcrt(P/"root.crt");issuer=loadcrt(P/"client_ca.crt")
    ca_check(root,ROOT_CN,1);ca_check(issuer,CLIENT_CA_CN,0,root)
    ctx=bao_context(P/"bootstrap-root.crt");verifier=load_verifier(P)
    enrollment=Enrollment.model_validate_json(Path("/credentials/enrollment.json").read_bytes())
    signer=Signer(actor,enrollment,P/"bootstrap-root.crt",issuer)
    store=AtomicStore(Path("/rotation")/"keys",issuer,ACTORS[actor][1])
    common={"actor":actor,"mode":mode,"run_id":run_id};certs={};paths={};start=None
    try:
        if mode=="rotate":
            signer.verify_acl();emit("acl_denials",**common,cross_role=403,foreign_cn=403)
        for i in range(4 if mode=="rotate" else 1):
            if start is not None:sleep_until(start+i*ROTATE_SECONDS)
            k,cert=signer.issue()
            if start is None:start=time.monotonic()
            dest=store.activate(k,cert,i);activation=time.monotonic()-start
            require(abs(activation-i*ROTATE_SECONDS)<=25,"Rotation missed 5-minute schedule")
            del k
            certs[i]=cert;paths[i]=dest
            # Load from atomic symlink, not staging path. Actual TLS+MCP SDK result, not merely file existence.
            emit("rotation_activated",**common,generation=i,elapsed_s=round(activation,3),**facts(cert))
            principal,traces=prove(store.root/"current",actor,verifier)
            emit("rotation_proof",**common,generation=i,principal=principal,**facts(cert),traces=traces,jwks_sha256=verifier.jwks_sha256)
            if i==1:
                principal,trace=prove(paths[0],actor,verifier,cross=False)
                emit("overlap_proof",**common,generation=0,principal=principal,**facts(certs[0]),traces=trace)
                # Deliberate retention of gen0 for one expiry test in memory, not production behavior.
                remaining=(certs[0].not_valid_after_utc-now()).total_seconds()
                if remaining>0:time.sleep(remaining+2)
                bearer,_=get_token(actor,verifier)
                old=raw_request(context(paths[0]),uuid.uuid4().hex,fingerprint(loadcrt(P/"gateway.crt")),extra={"Authorization":"Bearer "+bearer})
                require(acceptable("expired-certificate",old,fingerprint(loadcrt(P/"gateway.crt"))),"Actual expired-certificate denial required")
                emit("expiry_proof",**common,generation=0,**facts(certs[0]),result=old)
                store.prune(0)
            if i==2:store.prune(1)
        if mode=="rotate" and actor=="falcon":
            p,traces=prove(paths[2],actor,verifier,cross=False)
            emit("overlap_proof",**common,generation=2,principal=p,**facts(certs[2]),traces=traces)
            emit("revocation_ready",**common,generation=2,**facts(certs[2]))
            poll_crl(issuer,ctx,lambda crl:crl.get_revoked_certificate_by_serial_number(certs[2].serial_number) is not None,timeout=80)
            require(now()<certs[2].not_valid_after_utc,"Revocation test must precede expiry")
            denial=negative(paths[2],actor,verifier,403,"certificate_revoked")
            require(now()<certs[2].not_valid_after_utc,"Revocation test missed window")
            emit("revocation_proof",**common,generation=2,**facts(certs[2]),result=denial);store.prune(2)
            emit("outage_ready",**common,generation=3,**facts(certs[3]))
            poll_crl(issuer,ctx,lambda _:False,timeout=100,unavailable=True)
            before=(store.root/"current").resolve()
            try:signer.issue()
            except IssuerUnavailable:pass
            else:raise ValueError("Issuance unexpectedly succeeded")
            require((store.root/"current").resolve()==before and not (store.root/"gen-4").exists(),"Partial activation")
            denial=negative(store.root/"current",actor,verifier,503,"revocation_status_unavailable")
            require(now()<certs[3].not_valid_after_utc,"Outage certificate expired during test")
            emit("outage_proof",**common,generation=3,**facts(certs[3]),result=denial,issuance_failed=True,no_new_activation=True)
        elif mode=="rotate":store.prune(2)
        require(tcp_denied(MCP_HOST,8443),"Direct MCP path not denied")
        emit("gate08_result",**common,status="PASS",direct_mcp_denied=True)
    finally:
        signer.close();store.close()
if __name__=="__main__":
    for n in ("httpx","httpcore","mcp"):logging.getLogger(n).setLevel(logging.CRITICAL)
    try:run(*sys.argv[1:])
    except Exception as exc:
        emit("gate08_result",actor=sys.argv[1] if len(sys.argv)>1 else "unknown",status="FAIL",error=type(exc).__name__)
        sys.exit(1)
