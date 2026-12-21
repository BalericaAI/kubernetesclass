"""Finite, fixed targets only. Never sends mutation tools or arbitrary network destinations."""
import json, logging, sys, time, uuid, re
from pathlib import Path
import httpx
from rotation_probe import prove, context, pin, emit, get_token, SPOOF
from rotation_contracts import *
from rotator import Signer, AtomicStore
from oauth_contracts import load_verifier
from gateway_contracts import URL, PROTOCOL
from network_probe import connect
P=Path("/public")
def run(actor,run_id,mode):
    require(actor in ACTORS and mode=="threat","Fixed lab profile")
    common={"source":actor,"run_id":run_id,"mode":mode}
    ca=loadcrt(P/"client_ca.crt");verifier=load_verifier(P)
    signer=Signer(actor,Enrollment.model_validate_json(Path("/credentials/enrollment.json").read_bytes()),P/"bootstrap-root.crt",ca)
    store=AtomicStore(Path("/rotation")/"keys",ca,ACTORS[actor][1])
    try:
        k,c=signer.issue();pair=store.activate(k,c,0);del k
        ctx=context(pair);pin(ctx);emit("cert",**common,**facts(c))
        principal,traces=prove(pair,actor,verifier)
        emit("initial",**common,principal=principal,traces=traces)
        for kind in ("missing","malformed"):
            time.sleep(2)
            pid=uuid.uuid4().hex
            headers={"Accept":"application/json, text/event-stream","MCP-Protocol-Version":PROTOCOL,"X-P10-Probe-ID":pid,**SPOOF}
            if kind=="malformed":headers["Authorization"]="Bearer abc"
            with httpx.Client(verify=ctx,trust_env=False,follow_redirects=False,timeout=12) as cl:
                r=cl.post(URL,headers=headers,json={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_kingdom_status","arguments":{"kingdom":actor}}})
            gid=r.headers.get("X-P10-Gateway-Request-ID","")
            require(r.status_code==401 and r.json()=={"error":"oauth_denied"} and re.fullmatch("[a-f0-9]{32}",gid) and gid!="f"*32,"Actual OAuth denial required")
            emit("oauth_negative",**common,kind=kind,gateway_request_id=gid,probe_id=pid,status=401)
        plan=json.loads(Path("/targets/targets.json").read_bytes())
        for rnd in (1,2):
            for target in ("gateway","mcp","falcon","lindworm"):
                t=plan["targets"][target]
                for kind in ("service","pod"):
                    ip,pt=t[kind+"_ip"],t[kind+"_port"]
                    result=connect(ip,pt)
                    require(result["result"]==("connected" if target=="gateway" else "timeout"),"Unexpected path")
                    emit("tcp",**common,target=target,kind=kind,round=rnd,ip=ip,port=pt,**result)
        principal,traces=prove(pair,actor,verifier)
        emit("recovery",**common,principal=principal,traces=traces)
        emit("complete",**common,status="PASS")
    finally:signer.close();store.close()
if __name__=="__main__":
    for n in ("httpx","httpcore","mcp"):logging.getLogger(n).setLevel(logging.CRITICAL)
    try:run(*sys.argv[1:])
    except Exception as exc:
        emit("failure",error=type(exc).__name__);sys.exit(1)
