"""Real edge integration; only whitelisted evidence is retained."""
import http.client,ssl
from uuid import uuid4
from gate03_edge_probe import TunnelHTTPS
from gate08.live_probe import cases as matrix
from pep.routing import METHODS
from pep.schemas import BackendReceipt,strict_json

def cases(final=False):
    out=[]
    for p,r,o,s in matrix("baseline"):
        out.append((f"{p}-{r}-{o}",p,r,o,METHODS[o],f"/{r}/{o}","normal",s,True))
    for r in ("falcon","lindworm"):
        for mode in ("missing","invalid","spoof-no-key","query","body"):
            out.append((f"{r}-{mode}",None,r,"write" if mode=="body" else "read","POST" if mode=="body" else "GET",f"/{r}/"+("write" if mode=="body" else "read")+("?apikey=synthetic-invalid-only" if mode=="query" else ""),mode,401,False))
        out.append((f"{r}-forged-admin","hk-47",r,"write","POST",f"/{r}/write","spoof",403,True))
        if final:out.append((f"{r}-revoked","chewbacca",r,"read","GET",f"/{r}/read","revoked",401,False))
    for path in ("/gate03/identity","/read","/status"):
        out.append(("old-"+path.removeprefix("/"),"chewbacca",None,None,"GET",path,"normal",404,False))
    out.extend([("unknown","chewbacca",None,None,"GET","/falcon/unknown","normal",404,True),("wrong-method","chewbacca",None,None,"GET","/falcon/write","normal",405,True),("unexpected-query","chewbacca",None,None,"GET","/falcon/read?extra=1","normal",400,True)])
    return out

def execute(host,port,ctx,case,keys,old_key):
    name,p,r,o,method,path,mode,expected,app=case
    canary=str(uuid4())
    headers=[("X-Trace-ID",canary)]
    if mode in ("normal","spoof"):headers.append(("apikey",keys[p]))
    elif mode=="invalid":headers.append(("apikey","synthetic-invalid-only"))
    elif mode=="revoked":headers.append(("apikey",old_key))
    if mode in ("spoof","spoof-no-key"):
        headers.extend([("X-Consumer-Username","chewbacca"),("x-consumer-username","darth-malgus"),("X-Consumer-ID",str(uuid4())),("x-consumer-id",str(uuid4())),("X-Credential-Identifier","forged")])
    body=b"apikey=synthetic-invalid-only" if mode=="body" else None
    if body:headers.append(("Content-Type","application/x-www-form-urlencoded"))
    c=TunnelHTTPS(host,port,timeout=12,context=ctx)
    try:
        c.putrequest(method,path,skip_host=True,skip_accept_encoding=True)
        for k,v in [("Host",host),("Connection","close"),*headers]:c.putheader(k,v)
        if body is not None or method=="POST":c.putheader("Content-Length",str(len(body or b"")))
        c.endheaders(body)
        response=c.getresponse(); raw=response.read(8193)
        row={"case_id":name,"principal":p,"resource":r,"operation":o,"status":response.status,"trace_id":None,"backend_event_id":None,"backend_instance":None}
        if response.status!=expected or len(raw)>8192:raise ValueError("Unexpected HTTP status or response size: "+name)
        traces=[v for k,v in response.getheaders() if k.lower()=="x-trace-id"]
        if app:
            from uuid import UUID
            if len(traces)!=1 or str(UUID(traces[0]))!=traces[0] or traces[0]==canary:raise ValueError("Missing server trace")
            row["trace_id"]=traces[0];obj=strict_json(raw)
            if expected==200:
                rec=BackendReceipt.model_validate(obj,strict=True)
                if (rec.trace_id,rec.resource,rec.operation,rec.simulated,rec.effect)!=(row["trace_id"],r,o,o in ("write","restart","delete"),"none"):raise ValueError("Wrong receipt")
                row.update(backend_event_id=rec.event_id,backend_instance=rec.backend_instance)
            else:
                reasons={403:"scope_denied",404:"route_not_found",405:"method_not_allowed",400:"unexpected_query"}
                if obj!={"error":reasons[expected],"trace_id":row["trace_id"]}:raise ValueError("Unexpected PEP rejection")
        elif traces:raise ValueError("Unexpected PEP trace on gateway rejection")
        return row
    finally:c.close()
