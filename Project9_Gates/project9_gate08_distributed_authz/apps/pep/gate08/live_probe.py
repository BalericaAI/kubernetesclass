"""One-shot, non-listening classroom probe. Never ship in the runtime target."""
from __future__ import annotations
import asyncio, json, os, sys
from uuid import uuid4
from pep.schemas import Identity
from pep.config import Settings,routes_path
from pep.routing import load_routes,METHODS
from pep.enforcement import enforce
from .transport import TransportConfig,client,HttpPolicy,HttpBackend,bounded
from pep.schemas import strict_json

# Independent expected answers; no read of IAM policy or data.
GRANTS={"chewbacca":{"falcon":("read","status","write","restart")},
        "darth-malgus":{"lindworm":("read","status","write","restart")},
        "hk-47":{"falcon":("read","status"),"lindworm":("read","status")},
        "chopper":{"falcon":("read","status","write","restart"),"lindworm":("read","status")}}
PRINCIPALS=tuple(GRANTS)
RESOURCES=("falcon","lindworm")
OPERATIONS=("read","status","write","restart","delete")

def cases(mode):
    if mode=="baseline":
        return [(p,r,o,200 if o in GRANTS[p].get(r,()) else 403) for p in PRINCIPALS for r in RESOURCES for o in OPERATIONS]
    if mode=="outage": return [(p,r,"read",503) for p,r in (("chewbacca","falcon"),("darth-malgus","lindworm"),("hk-47","falcon"),("chopper","lindworm"))]
    if mode=="recovery": return [(p,r,"read",200) for p,r in (("chewbacca","falcon"),("darth-malgus","lindworm"),("hk-47","falcon"),("chopper","lindworm"))]
    raise ValueError("Unsupported test mode")

class Count:
    def __init__(self,backend): self.backend=backend; self.calls=0
    async def execute(self,route,trace):
        self.calls+=1
        return await self.backend.execute(route,trace)

async def run(config,mode,run_id):
    ctx,token=config.credential()
    routes=load_routes(routes_path()); settings=Settings(config.revision)
    async with client(verify=ctx,timeout=2) as pc,client(timeout=3) as bc:
        # Independently verify the actual runtime is still locked, even with forged headers.
        root=f"http://pep-service.ops.svc.{config.domain}:8080"
        status,body=await bounded(bc,"GET",root+"/readyz")
        if status!=200 or strict_json(body)!={"status":"ready","accepting_operations":False}: return 2
        async with bc.stream("GET",root+"/falcon/read",headers={"X-Consumer-Username":"chewbacca","X-Consumer-ID":str(uuid4())}) as resp:
            if resp.status_code!=503: return 2
        p=HttpPolicy(pc,config,token); b=Count(HttpBackend(bc,config.domain,routes))
        for i,(principal,resource,operation,status) in enumerate(cases(mode)):
            trace=str(uuid4()); identity=Identity(principal=principal,consumer_id=str(uuid4()))
            events=[]; before=b.calls
            out=await enforce(routes[METHODS[operation],f"/{resource}/{operation}"],identity,trace,settings,p,b,events.append)
            row={"run_id":run_id,"case_id":i,"principal":principal,"resource":resource,"operation":operation,"trace_id":trace,
                 "status":out.status,"dispatches":b.calls-before,"backend_event_id":out.receipt.event_id if out.receipt else None,
                 "events":[e.model_dump(mode="json",exclude_none=True) for e in events]}
            print(json.dumps(row,separators=(",",":")),flush=True)
            if out.status!=status or b.calls-before!=int(status==200): return 1
    return 0

def main():
    try:
        return asyncio.run(run(TransportConfig.from_env(),os.environ["PROBE_MODE"],os.environ["PROBE_RUN_ID"]))
    except Exception:
        print("Probe failed; inspect reviewed configuration and connectivity",file=sys.stderr); return 2
if __name__=="__main__": sys.exit(main())
