"""Fixed HTTP checks for the intentionally locked PEP, not a backend/OPA integration test."""
from __future__ import annotations
import http.client
import json
import os
import sys
from uuid import UUID

def cases():
    rows=[("health","GET","/healthz",{},None,200,"health"),
          ("ready","GET","/readyz",{},None,200,"locked")]
    spoof={"X-Consumer-Username":"chewbacca","X-Consumer-ID":"12345678-1234-4234-8234-123456789abc",
           "X-Trace-ID":"12345678-1234-4234-8234-123456789abc"}
    for resource in ("falcon","lindworm"):
        for op,m in (("read","GET"),("status","GET"),("write","POST"),("restart","POST"),("delete","DELETE")):
            rows.append((f"{resource}-{op}-no-identity",m,f"/{resource}/{op}",{},None,503,"identity_boundary_unavailable"))
            rows.append((f"{resource}-{op}-spoof",m,f"/{resource}/{op}",spoof,None,503,"identity_boundary_unavailable"))
    rows.extend([
        ("unknown","GET","/unknown",{},None,404,"route_not_found"),
        ("wrong-method","GET","/falcon/restart",{},None,405,"method_not_allowed"),
        ("query","GET","/falcon/read?x=1",{},None,400,"unexpected_query"),
        ("encoded","GET","/%66alcon/read",{},None,400,"invalid_path"),
        ("slash","GET","/falcon//read",{},None,400,"invalid_path"),
        ("trailing","GET","/falcon/read/",{},None,404,"route_not_found"),
        ("body","POST","/falcon/write",{},b"{}",400,"unexpected_body"),
        ("role","GET","/falcon/read",{"X-Role":"admin"},None,400,"invalid_headers"),
        ("upstream","GET","/falcon/read",{"X-Upstream-URL":"http://example.invalid"},None,400,"invalid_headers"),
        ("key","GET","/falcon/read",{"apikey":"synthetic-gate07-canary"},None,400,"invalid_headers"),
    ])
    return rows

def canonical_uuid(value):
    try: return isinstance(value,str) and str(UUID(value))==value
    except (ValueError,TypeError,AttributeError): return False

def run(host,run_id,port=8080):
    results=[]
    for name,method,path,headers,body,wanted,kind in cases():
        c=http.client.HTTPConnection(host,port,timeout=4)
        observed="transport_error"; trace=None; status=None
        try:
            c.request(method,path,body=body,headers=headers)
            r=c.getresponse(); status=r.status
            raw=r.read(8193)
            if len(raw)<=8192:
                obj=json.loads(raw)
                if status==wanted:
                    if kind=="health" and obj=={"status":"ok"}: observed=kind
                    elif kind=="locked" and obj=={"status":"ready","accepting_operations":False}: observed=kind
                    elif isinstance(obj,dict) and set(obj)=={"error","trace_id"} and obj["error"]==kind and canonical_uuid(obj["trace_id"]) and obj["trace_id"]==r.getheader("X-Trace-ID") and obj["trace_id"]!=headers.get("X-Trace-ID"):
                        trace=obj["trace_id"]; observed=kind
            results.append({"run_id":run_id,"case_id":name,"status":status,"observed":observed,"trace_id":trace})
        except (OSError,ValueError,TypeError,http.client.HTTPException):
            results.append({"run_id":run_id,"case_id":name,"status":status,"observed":"transport_error","trace_id":None})
        finally: c.close()
        if observed!=kind: break
    return results
def main():
    records=run(os.environ["PEP_HOST"],os.environ["PROBE_RUN_ID"])
    for r in records: print(json.dumps(r,separators=(",",":")),flush=True)
    return 0 if len(records)==len(cases()) and all(r["observed"]==case[-1] for r,case in zip(records,cases())) else 1
if __name__=="__main__": sys.exit(main())
