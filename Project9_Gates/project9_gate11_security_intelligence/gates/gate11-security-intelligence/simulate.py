"""Offline, explicitly synthetic incident exercise. No Kubernetes or model interaction."""
import sys,argparse
from pathlib import Path
from uuid import uuid4
from datetime import datetime,timezone,timedelta
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"apps/intelligence"));sys.path.insert(0,str(ROOT/"apps/pep"))
from gate11.schemas import *
from gate11.store import Store,write_snapshot
from gate11.correlate import correlate
REV="sha256:"+"1"*64
def fixtures():
    now=(datetime.now(timezone.utc)-timedelta(seconds=120)).isoformat()
    events=[]
    def wrap(p,ident,ts=now):
        events.append(Observation(event_id=ident,observed_at=ts,origin="synthetic",source_ref="gate11-offline-exercise",payload=p))
    def pep(t,typ,reason,**kw):
        ident=str(uuid4())
        e=PepEvent(event_id=ident,trace_id=t,timestamp=now,event_type=typ,reason_code=reason,principal="chopper",resource="falcon",operation="read",**kw)
        wrap(Pep(event=e),ident)
    def receipt(t):
        ident=str(uuid4());e=BackendReceipt(schema_version="1",event_id=ident,trace_id=t,timestamp=now,source="backend",event_type="backend_execution",resource="falcon",operation="read",backend_instance=str(uuid4()),execution_outcome="success",simulated=False,effect="none")
        wrap(Receipt(event=e),ident);return ident
    def decision(t,allow):
        pep(t,"authorization_decision","explicit_allow" if allow else "scope_denied",decision="allow" if allow else "deny",policy_revision=REV,http_status=None if allow else 403)
    t=str(uuid4());decision(t,True);rec=receipt(t);pep(t,"execution_outcome","backend_success",policy_revision=REV,http_status=200,execution_outcome="success",backend_event_id=rec)
    decision(str(uuid4()),False)
    pep(str(uuid4()),"authorization_decision","policy_unavailable",decision="indeterminate",http_status=503)
    t=str(uuid4());decision(t,True) # missing outcome
    t=str(uuid4());decision(t,False);receipt(t) # contradictory receipt
    wrap(RevisionCheck(expected=REV,observed="sha256:"+"2"*64),str(uuid4()))
    wrap(Probe(code="spoof_denied",case_id="forged-admin",trace_id=str(uuid4()),principal="chopper",resource="lindworm",source_role="edge",status=403),str(uuid4()))
    wrap(Probe(code="network_blocked",case_id="bypass-blocked",source_role="chopper",resource="falcon"),str(uuid4()))
    wrap(Probe(code="network_reachable",case_id="bypass-reachable",source_role="chopper",resource="falcon"),str(uuid4()))
    return events
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--directory",type=Path,required=True);a=p.parse_args()
    a.directory.mkdir(parents=True,exist_ok=False)
    store=Store(a.directory/"synthetic.sqlite3",binding="synthetic-only")
    rows=fixtures();store.put(rows);assert store.put(rows)==0;findings=correlate(store.read_all(),REV)
    result={"schema_version":"1","exercise":"synthetic-only","store_id":store.store_id,"revision":REV,"event_count":len(rows),"findings":findings,"events":[{"observation":e.model_dump(mode="json"),"sha256":e.hash} for e in store.read_all()]}
    write_snapshot(a.directory/"snapshot.json",result);store.close()
    print("SYNTHETIC exercise:",len(rows),"observations;",len(findings),"findings; no live incident claim.")
if __name__=="__main__":main()
