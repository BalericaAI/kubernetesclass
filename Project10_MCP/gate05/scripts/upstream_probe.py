"""Actual SDK, network and direct upstream TLS test Jobs."""
import hashlib,asyncio,http.client,json,logging,re,socket,ssl,sys,uuid
from datetime import timedelta
from pathlib import Path
from importlib.metadata import version
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from p10_mcp.contracts import INPUTS,parse_receipt
from upstream_contracts import *
from gateway_probe import tls_context,tcp_denied
PUBLIC=Path("/public")
FORGED="f"*32
SPOOF={"X-P10-Client-Identity":"forged.invalid","X-P10-Client-Serial":"DEAD",
       "X-P10-Client-Cert-SHA256":"0"*64,"X-P10-Gateway-Request-ID":FORGED}
def strict_tls(folder=None):
    return tls_context(PUBLIC/"root.crt",Path(folder)/"tls.crt" if folder else None,Path(folder)/"tls.key" if folder else None)
def direct_request(ctx,expected,host=MCP_HOST,port=8443,sni=MCP_HOST,headers=None):
    data=json.dumps({"jsonrpc":"2.0","id":1,"method":"tools/call",
                     "params":{"name":"get_kingdom_status","arguments":{"kingdom":"falcon"}}}).encode()
    hs={"Host":MCP_HOST+":8443","Content-Type":"application/json","Accept":"application/json, text/event-stream",
        "MCP-Protocol-Version":PROTOCOL,"Connection":"close","Content-Length":str(len(data)),**(headers or SPOOF)}
    req=("POST /mcp HTTP/1.1\r\n"+"\r\n".join(f"{k}: {v}" for k,v in hs.items())+"\r\n\r\n").encode()+data
    result={"kind":"INCONCLUSIVE"}
    try:
        with socket.create_connection((host,port),timeout=5) as raw:
            with ctx.wrap_socket(raw,server_hostname=sni) as tls:
                tls.settimeout(6);result.update(peer_sha256=hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest(),tls=tls.version())
                require(result["peer_sha256"]==expected and result["tls"]=="TLSv1.3","Peer pin")
                tls.sendall(req);res=http.client.HTTPResponse(tls);res.begin()
                data=json.loads(res.read(4096))
                result.update(kind="HTTP",status=res.status,deny_id=res.getheader("X-P10-MCP-Deny-ID"),error=data.get("error"))
    except ssl.SSLError as exc:result.update(kind="TLS_REJECT",reason=exc.reason)
    except (http.client.RemoteDisconnected,BrokenPipeError,ConnectionResetError):
        if result.get("peer_sha256")==expected and result.get("tls")=="TLSv1.3":result["kind"]="VERIFIED_PEER_NO_HTTP"
    except (OSError,ValueError,http.client.HTTPException):pass
    return result
def approved_direct(case,r,mcp_hash):
    if case=="wrong-sni":
        return r.get("kind")=="TLS_REJECT" and r.get("reason") in {"TLSV1_UNRECOGNIZED_NAME","TLSV1_ALERT_UNRECOGNIZED_NAME","UNEXPECTED_EOF_WHILE_READING"}
    if r.get("peer_sha256")!=mcp_hash or r.get("tls")!="TLSv1.3":return False
    if case=="no-cert":
        return (r.get("kind")=="TLS_REJECT" and r.get("reason")=="TLSV13_ALERT_CERTIFICATE_REQUIRED") or r.get("kind")=="VERIFIED_PEER_NO_HTTP"
    if case in ("ai-cert","same-profile-not-enrolled"):
        return (r.get("kind")=="HTTP" and r.get("status")==403 and r.get("error")=="upstream_denied"
                and isinstance(r.get("deny_id"),str) and re.fullmatch(r"[a-f0-9]{32}",r["deny_id"]) is not None)
    return False
async def sdk(ctx,url=URL,spoof=False):
    require(version("mcp")==SDK_VERSION)
    probe=uuid.uuid4().hex;calls={}
    async def hook(response):
        try:body=json.loads(response.request.content)
        except (ValueError,httpx.RequestNotRead):return
        if not isinstance(body,dict) or body.get("method")!="tools/call":return
        k=body["params"]["arguments"]["kingdom"]
        gid=response.headers.get("X-P10-Gateway-Request-ID")
        require(response.status_code==200 and gid and re.fullmatch(r"[a-f0-9]{32}",gid) and gid!=FORGED and k not in calls,"Call response correlation")
        calls[k]=gid
    hs={"X-P10-Probe-ID":probe,**(SPOOF if spoof else {})}
    async with httpx.AsyncClient(verify=ctx,trust_env=False,follow_redirects=False,timeout=httpx.Timeout(8,connect=5),
         limits=httpx.Limits(max_keepalive_connections=0),headers=hs,event_hooks={"response":[hook]}) as client:
        async with streamable_http_client(url,http_client=client,terminate_on_close=False) as (read,write,sid):
            async with ClientSession(read,write,read_timeout_seconds=timedelta(seconds=8)) as session:
                init=await session.initialize();require(init.protocolVersion==PROTOCOL and init.serverInfo.name=="project10-kingdoms" and sid() is None)
                tools=await session.list_tools();require({t.name for t in tools.tools}==set(INPUTS))
                traces=[]
                for k in ("falcon","lindworm"):
                    result=await session.call_tool("get_kingdom_status",{"kingdom":k})
                    require(not result.isError and result.structuredContent is not None,"Tool failed")
                    receipt=parse_receipt(result.structuredContent)
                    require(receipt.kingdom==k and receipt.operation=="get_kingdom_status" and receipt.data.state=="healthy-simulation")
                    traces.append({"gateway_request_id":calls[k],"request_id":receipt.request_id,"kingdom":k,"operation":receipt.operation})
    return {"probe_id":probe,"protocol":PROTOCOL,"sdk":SDK_VERSION,"traces":traces,"spoof":spoof}
def verify_gateway_peer(ctx):
    with socket.create_connection((GATEWAY,443),timeout=5) as raw:
        with ctx.wrap_socket(raw,server_hostname=GATEWAY) as tls:
            require(tls.version()=="TLSv1.3")
            sha=hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
            require(sha==fingerprint(loadcrt(PUBLIC/"gateway.crt")),"Edge pin")
            return sha
def run(mode):
    report={"probe":"gate05-"+mode,"scope":"live","status":"FAIL","cases":{},"checks":{}}
    if mode=="direct":
        sha=fingerprint(loadcrt(PUBLIC/"mcp-server.crt"))
        # Root-only client trust verifies the actual server chain delivered on wire.
        for case,ctx,kwargs in (("no-cert",strict_tls(),{}),("ai-cert",strict_tls("/client"),{}),
             ("same-profile-not-enrolled",strict_tls("/other-peer"),{}),
             ("wrong-sni",strict_tls("/other-peer"),{"sni":"wrong.invalid"})):
            r=direct_request(ctx,sha,**kwargs)
            report["cases"][case]=r;report["checks"][case]="PASS" if approved_direct(case,r,sha) else "FAIL"
    else:
        ctx=strict_tls("/client")
        report["gateway_sha256"]=verify_gateway_peer(ctx)
        report["cases"]["sdk"]=asyncio.run(asyncio.wait_for(sdk(ctx,spoof=mode=="exercise"),timeout=70))
        report["checks"]["sdk"]="PASS"
        report["checks"]["direct-network-denied"]="PASS" if tcp_denied(MCP_HOST,8443) else "FAIL"
    report["status"]="PASS" if all(v=="PASS" for v in report["checks"].values()) else "FAIL"
    return report
def main():
    for logger in ("mcp","httpx","httpcore"):logging.getLogger(logger).setLevel(logging.CRITICAL)
    mode=sys.argv[1] if len(sys.argv)==2 else ""
    try:
        require(mode in ("exercise","direct","after"));result=run(mode)
    except Exception as exc:result={"probe":"gate05-"+mode,"scope":"live","status":"FAIL","error":type(exc).__name__}
    print(json.dumps(result,separators=(",",":")),flush=True)
    return 0 if result["status"]=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
