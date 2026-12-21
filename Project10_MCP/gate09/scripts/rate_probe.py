"""One controlled short-lived Falcon leaf, true gateway TLS, bounded abuse/normal tests."""
import concurrent.futures, json, logging, re, socket, time, uuid, sys
from pathlib import Path
import httpx
from rotation_contracts import *
from rotator import Signer, AtomicStore
from rotation_probe import prove, context, pin, emit
from gateway_contracts import GATEWAY,URL,PROTOCOL
from oauth_contracts import load_verifier
P=Path("/public")
def request(ctx,kind):
    pid=uuid.uuid4().hex
    data=b"{}" if kind!="body" else b"x"*(17*1024)
    with httpx.Client(verify=ctx,trust_env=False,follow_redirects=False,timeout=12) as client:
        resp=client.post(URL,content=data,headers={"Content-Type":"application/json","Accept":"application/json, text/event-stream","X-P10-Probe-ID":pid,"MCP-Protocol-Version":PROTOCOL})
        gid=resp.headers.get("X-P10-Gateway-Request-ID","")
        require(re.fullmatch(r"[a-f0-9]{32}",gid) is not None,"Request ID")
        return {"kind":kind,"probe_id":pid,"gateway_request_id":gid,"http_status":resp.status_code}
def slow_body(ctx):
    pid=uuid.uuid4().hex
    with socket.create_connection((GATEWAY,443),timeout=5) as raw,ctx.wrap_socket(raw,server_hostname=GATEWAY) as c:
        c.settimeout(14)
        c.sendall((f"POST /mcp HTTP/1.1\r\nHost: {GATEWAY}\r\nContent-Type: application/json\r\nContent-Length: 1024\r\nX-P10-Probe-ID: {pid}\r\nConnection: close\r\n\r\n"+ "{").encode())
        start=time.monotonic()
        try:response=c.recv(2048)
        except (ssl.SSLEOFError,ConnectionResetError):response=b""
        elapsed=time.monotonic()-start
        require(6<=elapsed<=13 and (not response or response.startswith(b"HTTP/1.1 408")),"Slow body not bounded")
        return {"kind":"slow_body","probe_id":pid,"elapsed_s":round(elapsed,3),"response":"closed" if not response else "HTTP408"}
def run(source,run_id,mode):
    require(source=="agent" and mode=="rate","Scope")
    issuer=loadcrt(P/"client_ca.crt");verifier=load_verifier(P)
    enrollment=Enrollment.model_validate_json(Path("/credentials/enrollment.json").read_bytes())
    signer=Signer("falcon",enrollment,P/"bootstrap-root.crt",issuer)
    store=AtomicStore(Path("/rotation")/"keys",issuer,ACTORS["falcon"][1])
    common={"source":source,"mode":mode,"run_id":run_id}
    try:
        k,c=signer.issue();pair=store.activate(k,c,0);del k
        ctx=context(pair);pin(ctx)
        emit("rate_cert",**common,**facts(c))
        principal,traces=prove(pair,"falcon",verifier)
        emit("authorized_before",**common,principal=principal,traces=traces)
        time.sleep(2)
        b=request(ctx,"baseline");require(b["http_status"]==401,"OAuth remains mandatory")
        emit("rate_http",**common,**b)
        time.sleep(2)
        # One bounded, instructor-controlled burst of exactly 20 requests. No tokens/tools or arbitrary load.
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
            burst=list(pool.map(lambda _:request(context(pair),"burst"),range(20)))
        require(all(b["http_status"] in (401,429) for b in burst) and any(b["http_status"]==429 for b in burst),"429 required")
        for b in burst:emit("rate_http",**common,**b)
        time.sleep(2)
        b=request(ctx,"body");require(b["http_status"]==413,"Body limit")
        emit("rate_http",**common,**b)
        time.sleep(2)
        emit("slow_body",**common,**slow_body(ctx))
        time.sleep(2)
        principal,traces=prove(pair,"falcon",verifier)
        emit("authorized_after",**common,principal=principal,traces=traces)
        emit("rate_complete",**common,status="PASS")
    finally:
        signer.close();store.close()
if __name__=="__main__":
    for n in ("httpx","httpcore","mcp"):logging.getLogger(n).setLevel(logging.CRITICAL)
    try:run(*sys.argv[1:])
    except Exception as e:emit("rate_error",error=type(e).__name__);sys.exit(1)
