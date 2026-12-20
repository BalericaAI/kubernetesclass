"""Poll exact named Pod logs with read-only, short-lived Kubernetes credentials."""
import http.client,json,os,ssl,time
from pathlib import Path
from urllib.parse import urlencode,quote
from .schemas import Config,parse_live,digest,utcnow,timestamp,uuid_for
from .store import Store,write_snapshot,verify_snapshot
from .correlate import correlate
SA=Path("/var/run/secrets/kubernetes.io/serviceaccount")
LIMIT=262144
class API:
    def __init__(self):
        self.host=os.environ["KUBERNETES_SERVICE_HOST"];self.port=int(os.environ.get("KUBERNETES_SERVICE_PORT_HTTPS") or os.environ["KUBERNETES_SERVICE_PORT"])
        self.context=ssl.create_default_context(cafile=str(SA/"ca.crt"));self.context.minimum_version=ssl.TLSVersion.TLSv1_2
    def get(self,path,limit):
        token=(SA/"token").read_text().strip()
        if not token or len(token)>16384:raise ValueError("Invalid token")
        c=http.client.HTTPSConnection(self.host,self.port,timeout=5,context=self.context)
        try:
            c.request("GET",path,headers={"Authorization":"Bearer "+token,"Accept-Encoding":"identity","Connection":"close"})
            r=c.getresponse()
            if r.status!=200:raise ValueError("API read failed")
            raw=r.read(limit+1)
            if len(raw)>=limit:raise ValueError("Read cap reached; telemetry incomplete")
            return raw
        finally:c.close()
    def collect(self,target,since):
        base=f"/api/v1/namespaces/{quote(target.namespace,safe='')}/pods/{quote(target.pod,safe='')}"
        def pod():
            o=json.loads(self.get(base,131072));m=o["metadata"]
            if m["uid"]!=target.uid or m.get("deletionTimestamp") or o["status"]["phase"]!="Running":raise ValueError("Source identity changed")
            statuses=[c for c in o["status"]["containerStatuses"] if c["name"]==target.container]
            if len(statuses)!=1 or statuses[0]["restartCount"]!=0 or not statuses[0].get("ready"):raise ValueError("Source restarted or not ready")
        pod()
        q=urlencode({"container":target.container,"sinceTime":since,"limitBytes":LIMIT})
        raw=self.get(base+"/log?"+q,LIMIT).decode("utf-8")
        rows=[]
        for line in raw.splitlines():
            event=parse_live(line,target,since)
            if event is not None:rows.append(event)
        pod()
        return rows
def snapshot(store,config,health,error,last_success):
    events=store.read_all();now=utcnow()
    findings=correlate(events,config.approved_revision,now)
    if health!="healthy":findings.append({"finding_id":uuid_for("collector_degraded",store.store_id),"code":"collector_degraded","severity":"high","origin":"live","trace_id":None,"evidence_ids":[]})
    return {"schema_version":"1","store_id":store.store_id,"config_sha256":digest(config.model_dump(mode="json")),"revision":config.approved_revision,
            "generated_at":now,"last_success":last_success,"health":health,"error":error,
            "retention_days_target":365,"max_rows":store.limit,"event_count":len(events),
            "events":[{"observation":e.model_dump(mode="json"),"sha256":e.hash} for e in events],
            "findings":findings}
def main():
    os.umask(0o077)
    config=Config.model_validate_json(Path("/config/config.json").read_bytes(),strict=True)
    store=Store("/evidence/evidence.sqlite3",binding=digest(config.model_dump(mode="json")))
    api=API();store.put(config.accepted);last=None
    Path("/evidence/snapshot.json").unlink(missing_ok=True)
    while True:
        try:
            # Commit only after every source was successfully read and checked.
            rows=[e for target in config.targets for e in api.collect(target,config.live_since)]
            present={e.event_id for e in rows}
            if any(e.origin=="live" and e.event_id not in present for e in store.read_all()):raise ValueError("Previously visible log event missing; possible rotation")
            store.put(rows);health="healthy";error=None;last=utcnow()
        except (ValueError,OSError,KeyError,TypeError,http.client.HTTPException):
            health="degraded";error="collection_or_validation_failed"
        # DB corruption/full-page errors are fatal and leave readiness failing.
        write_snapshot("/evidence/snapshot.json",snapshot(store,config,health,error,last))
        print(json.dumps({"gate":"11","health":health,"last_success":last}),flush=True)
        time.sleep(config.poll_seconds)
def ready():
    try:
        p=verify_snapshot(Path("/evidence/snapshot.json").read_text())
        age=(timestamp(utcnow())-timestamp(p["generated_at"])).total_seconds()
        return 0 if p["health"]=="healthy" and p["last_success"] and 0<=age<=60 else 1
    except Exception:return 1
if __name__=="__main__":main()
