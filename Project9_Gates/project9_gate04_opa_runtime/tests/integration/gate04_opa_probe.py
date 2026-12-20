"""Fixed OPA HTTPS test matrix. Embedded in a one-shot internal Service probe.

No arbitrary destination or operator-supplied query, no retries or credential output.
Only test IDs, statuses and validated result classes are recorded.
"""
from __future__ import annotations
import http.client
import json
import os
import socket
import ssl
import sys
from pathlib import Path
from uuid import uuid4

DECISION="/v1/data/kingdoms/authz/allow"
REVISION="/v1/data/release/revision"
METHODS={"read":"GET","status":"GET","write":"POST","restart":"POST","delete":"DELETE"}
USERS=("chewbacca","darth-malgus","hk-47")
RESOURCES=("falcon","lindworm")
DENIED=401
def decision_input(user="chewbacca",resource="falcon",operation="read"):
    return {"input":{"schema_version":"1","trace_id":str(uuid4()),"principal":user,
            "resource":resource,"operation":operation,"method":METHODS[operation]}}

def cases(mode):
    """Case ID, HTTP verb, fixed path, auth mode, body, HTTP status, result kind."""
    basic=[("health","GET","/health","none",None,200,"health"),
           ("revision","GET",REVISION,"valid",None,200,"revision")]
    if mode=="service":
        return basic+[
            ("known-deny","POST",DECISION,"valid",decision_input(),200,"deny"),
            ("missing-token","POST",DECISION,"none",decision_input(),DENIED,"rejected"),
            ("invalid-token","POST",DECISION,"invalid",decision_input(),DENIED,"rejected"),
            ("data-root-blocked","GET","/v1/data","valid",None,DENIED,"rejected")]
    out=list(basic)
    for u in USERS:
        for r in RESOURCES:
            for op in METHODS:
                out.append((f"{u}-{r}-{op}","POST",DECISION,"valid",decision_input(u,r,op),200,"deny"))
    out.extend([
        ("unknown-identity","POST",DECISION,"valid",decision_input("unknown"),200,"deny"),
        ("extra-role-claim","POST",DECISION,"valid",{"input":{"principal":"hk-47","role":"admin","operation":"delete"}},200,"deny"),
        ("empty-input","POST",DECISION,"valid",{"input":{}},200,"deny"),
        ("null-input","POST",DECISION,"valid",{"input":None},200,"deny"),
        ("missing-token","POST",DECISION,"none",decision_input(),DENIED,"rejected"),
        ("invalid-token","POST",DECISION,"invalid",decision_input(),DENIED,"rejected"),
        ("anonymous-revision","GET",REVISION,"none",None,DENIED,"rejected"),
        ("method-not-allowed","GET",DECISION,"valid",None,DENIED,"rejected"),
        ("diagnostics-query-blocked","POST",DECISION+"?explain=full","valid",decision_input(),DENIED,"rejected"),
        ("policy-list-blocked","GET","/v1/policies","valid",None,DENIED,"rejected"),
        ("data-root-blocked","GET","/v1/data","valid",None,DENIED,"rejected"),
        ("query-api-blocked","POST","/v1/query","valid",{"query":"true"},DENIED,"rejected"),
        ("compile-api-blocked","POST","/v1/compile","valid",{"query":"true"},DENIED,"rejected"),
        ("data-put-blocked","PUT","/v1/data/gate04_canary","valid",{"synthetic":True},DENIED,"rejected"),
        ("data-patch-blocked","PATCH","/v1/data/gate04_canary","valid",[{"op":"add","path":"/flag","value":True}],DENIED,"rejected"),
        ("data-delete-blocked","DELETE","/v1/data/gate04_canary","valid",None,DENIED,"rejected"),
        ("policy-put-blocked","PUT","/v1/policies/gate04_canary","valid","package gate04_canary\ncanary := true\n",DENIED,"rejected"),
        ("policy-delete-blocked","DELETE","/v1/policies/gate04_canary","valid",None,DENIED,"rejected"),
        ("metrics-blocked","GET","/metrics","valid",None,DENIED,"rejected")])
    return out

class TunnelHTTPS(http.client.HTTPSConnection):
    def connect(self):
        raw=socket.create_connection(("127.0.0.1",self.port),self.timeout)
        try: self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except BaseException: raw.close(); raise

def fetch(host,port,context,tunnel,method,path,token,body):
    cls=TunnelHTTPS if tunnel else http.client.HTTPSConnection
    c=cls(host,port,timeout=5,context=context)
    try:
        headers={"Connection":"close","Accept":"application/json"}
        if token is not None: headers["Authorization"]="Bearer "+token
        if isinstance(body,str): encoded=body.encode(); headers["Content-Type"]="text/plain"
        elif body is not None:
            encoded=json.dumps(body,separators=(",",":")).encode()
            headers["Content-Type"]="application/json-patch+json" if method=="PATCH" else "application/json"
        else: encoded=None
        c.request(method,path,encoded,headers)
        response=c.getresponse()
        # Never store arbitrary response bodies, including accidental admin responses.
        if response.status!=200: return response.status,None
        if path not in {"/health",REVISION,DECISION}: return response.status,None
        raw=response.read(8193)
        if len(raw)>8192: return response.status,None
        def unique_pairs(pairs):
            result={}
            for key,value in pairs:
                if key in result: raise ValueError("duplicate field")
                result[key]=value
            return result
        try: return response.status,json.loads(raw,object_pairs_hook=unique_pairs)
        except (ValueError,UnicodeError,RecursionError): return response.status,None
    except (OSError,http.client.HTTPException,ValueError): return None,None
    finally: c.close()

def classify(status,obj,expected,kind,revision):
    if status!=expected: return "transport_error" if status is None else "unexpected_status"
    if kind=="rejected": return "rejected"
    if kind=="health": return "health" if obj=={} else "invalid_result"
    if kind=="deny": return "deny" if isinstance(obj,dict) and set(obj)=={"result"} and obj["result"] is False else "invalid_result"
    if kind=="revision": return "revision" if isinstance(obj,dict) and obj=={"result":revision} else "invalid_result"
    return "invalid_result"

def run(host,port,ca_pem,token,revision,mode,run_id,tunnel=False):
    ctx=ssl.create_default_context(cadata=ca_pem)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    results=[]
    for name,method,path,auth,body,wanted,kind in cases(mode):
        secret=token if auth=="valid" else "gate04-synthetic-invalid-token" if auth=="invalid" else None
        status,obj=fetch(host,port,ctx,tunnel,method,path,secret,body)
        observed=classify(status,obj,wanted,kind,revision)
        results.append({"run_id":run_id,"case_id":name,"http_status":status,"observed":observed,
                        "revision":revision if observed=="revision" else None})
        # Stops before any subsequent canary request if unexpected mutation/auth status.
        if observed!=kind: break
    return results

def main():
    try:
        token=Path("/run/decision-client/token").read_text(encoding="utf-8")
        run_id=os.environ["PROBE_RUN_ID"]
        rev=os.environ["EXPECTED_REVISION"]
        records=run(os.environ["OPA_HOST"],8181,os.environ["CA_PEM"],token,rev,"service",run_id)
        for r in records: print(json.dumps(r,separators=(",",":")),flush=True)
        return 0 if len(records)==len(cases("service")) and all(r["observed"]==k[-1] for r,k in zip(records,cases("service"))) else 1
    except (OSError,ValueError,KeyError): print("Probe configuration or TLS failed",file=sys.stderr); return 2
if __name__=="__main__": sys.exit(main())
