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

MATRIX = [['chewbacca', 'falcon', 'read', True], ['chewbacca', 'falcon', 'status', True], ['chewbacca', 'falcon', 'write', True], ['chewbacca', 'falcon', 'restart', True], ['chewbacca', 'falcon', 'delete', False], ['chewbacca', 'lindworm', 'read', False], ['chewbacca', 'lindworm', 'status', False], ['chewbacca', 'lindworm', 'write', False], ['chewbacca', 'lindworm', 'restart', False], ['chewbacca', 'lindworm', 'delete', False], ['darth-malgus', 'falcon', 'read', False], ['darth-malgus', 'falcon', 'status', False], ['darth-malgus', 'falcon', 'write', False], ['darth-malgus', 'falcon', 'restart', False], ['darth-malgus', 'falcon', 'delete', False], ['darth-malgus', 'lindworm', 'read', True], ['darth-malgus', 'lindworm', 'status', True], ['darth-malgus', 'lindworm', 'write', True], ['darth-malgus', 'lindworm', 'restart', True], ['darth-malgus', 'lindworm', 'delete', False], ['hk-47', 'falcon', 'read', True], ['hk-47', 'falcon', 'status', True], ['hk-47', 'falcon', 'write', False], ['hk-47', 'falcon', 'restart', False], ['hk-47', 'falcon', 'delete', False], ['hk-47', 'lindworm', 'read', True], ['hk-47', 'lindworm', 'status', True], ['hk-47', 'lindworm', 'write', False], ['hk-47', 'lindworm', 'restart', False], ['hk-47', 'lindworm', 'delete', False], ['chopper', 'falcon', 'read', True], ['chopper', 'falcon', 'status', True], ['chopper', 'falcon', 'write', True], ['chopper', 'falcon', 'restart', True], ['chopper', 'falcon', 'delete', False], ['chopper', 'lindworm', 'read', True], ['chopper', 'lindworm', 'status', True], ['chopper', 'lindworm', 'write', False], ['chopper', 'lindworm', 'restart', False], ['chopper', 'lindworm', 'delete', False]]

def cases(mode):
    if mode not in {"service-baseline","service-revoked","service-restored","replica-baseline","replica-revoked","replica-restored","previous"}:
        raise ValueError("Unsupported probe mode")
    def expected_for(u,r,o,expected):
        if u=="chopper" and (mode=="previous" or (mode.endswith("revoked") and r=="lindworm")):
            return False
        return expected
    basic=[("health","GET","/health","none",None,200,"health"),
           ("revision","GET",REVISION,"valid",None,200,"revision")]
    def decision(name,body,allow=False):
        return (name,"POST",DECISION,"valid",body,200,"allow" if allow else "deny")
    auth_cases=[
        ("missing-token","POST",DECISION,"none",decision_input(),DENIED,"rejected"),
        ("invalid-token","POST",DECISION,"invalid",decision_input(),DENIED,"rejected"),
        ("data-root-blocked","GET","/v1/data","valid",None,DENIED,"rejected")]
    if mode.startswith("service-"):
        return basic+[decision("falcon-operator",decision_input(),True),
                      decision("cross-kingdom",decision_input(resource="lindworm")),
                      decision("auditor-write",decision_input("hk-47","falcon","write")),
                      decision("delete-denied",decision_input(operation="delete")),
                      decision("chopper-falcon-restart",decision_input("chopper","falcon","restart"),True),
                      decision("chopper-lindworm-read",decision_input("chopper","lindworm","read"),not mode.endswith("revoked")),
                      decision("chopper-lindworm-write",decision_input("chopper","lindworm","write"))]+auth_cases
    out=basic+[decision(f"{u}-{r}-{o}",decision_input(u,r,o),expected_for(u,r,o,expected))
               for u,r,o,expected in MATRIX]
    good=decision_input()["input"]
    malformed={"empty":{}, "null":None, "array":[], "string":"read",
        "missing-trace":{k:v for k,v in good.items() if k!="trace_id"},
        "role-spoof":dict(good,role="admin"), "unknown-user":dict(good,principal="unknown"),
        "unknown-resource":dict(good,resource="FALCON"), "unknown-op":dict(good,operation="exec"),
        "wrong-method":dict(good,method="POST"), "numeric-schema":dict(good,schema_version=1),
        "invalid-trace":dict(good,trace_id="invalid"),
        "uppercase-trace":dict(good,trace_id="12345678-1234-4234-8234-123456789ABC"),
        "array-principal":dict(good,principal=["chewbacca"]), "null-resource":dict(good,resource=None),
        "numeric-op":dict(good,operation=1)}
    out.extend(decision("malformed-"+n,{"input":v}) for n,v in malformed.items())
    return out+auth_cases+[
        ("anonymous-revision","GET",REVISION,"none",None,DENIED,"rejected"),
        ("method-not-allowed","GET",DECISION,"valid",None,DENIED,"rejected"),
        ("diagnostic-blocked","POST",DECISION+"?explain=full","valid",decision_input(),DENIED,"rejected"),
        ("policy-list-blocked","GET","/v1/policies","valid",None,DENIED,"rejected"),
        ("query-blocked","POST","/v1/query","valid",{"query":"true"},DENIED,"rejected"),
        ("compile-blocked","POST","/v1/compile","valid",{"query":"true"},DENIED,"rejected"),
        ("metrics-blocked","GET","/metrics","valid",None,DENIED,"rejected"),
    ]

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
    if kind in {"allow","deny"}: return kind if isinstance(obj,dict) and set(obj)=={"result"} and obj["result"] is (kind=="allow") else "invalid_result"
    if kind=="revision": return "revision" if isinstance(obj,dict) and obj=={"result":revision} else "invalid_result"
    return "invalid_result"

def run(host,port,ca_pem,token,revision,mode,run_id,tunnel=False):
    ctx=ssl.create_default_context(cadata=ca_pem)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    results=[]
    for name,method,path,auth,body,wanted,kind in cases(mode):
        secret=token if auth=="valid" else "gate06-synthetic-invalid-token" if auth=="invalid" else None
        status,obj=fetch(host,port,ctx,tunnel,method,path,secret,body)
        observed=classify(status,obj,wanted,kind,revision)
        results.append({"run_id":run_id,"case_id":name,"http_status":status,"observed":observed,
                        "revision":revision if observed=="revision" else None})
        # Stop immediately on an unexpected decision, status or revision.
        if observed!=kind: break
    return results

def main():
    try:
        token=Path("/run/decision-client/token").read_text(encoding="utf-8")
        run_id=os.environ["PROBE_RUN_ID"]
        rev=os.environ["EXPECTED_REVISION"]
        mode="service-"+os.environ["IAM_VARIANT"]
        records=run(os.environ["OPA_HOST"],8181,os.environ["CA_PEM"],token,rev,mode,run_id)
        for r in records: print(json.dumps(r,separators=(",",":")),flush=True)
        return 0 if len(records)==len(cases(mode)) and all(r["observed"]==k[-1] for r,k in zip(records,cases(mode))) else 1
    except (OSError,ValueError,KeyError): print("Probe configuration or TLS failed",file=sys.stderr); return 2
if __name__=="__main__": sys.exit(main())
