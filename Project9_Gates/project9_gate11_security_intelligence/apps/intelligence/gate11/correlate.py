"""Deterministic correlation; observations and findings are not execution authority."""
from collections import defaultdict
from .schemas import Pep,Receipt,Probe,RevisionCheck,timestamp,utcnow,uuid_for
SEVERITY={"authorized_execution":"info","authorization_denied":"medium","request_rejected":"medium","spoof_denied":"medium","network_blocked":"info","network_reachable":"high","policy_unavailable":"high","policy_drift":"high","backend_unknown":"high","correlation_gap":"high","unexpected_execution":"critical","decision_conflict":"critical","collector_degraded":"high"}
def correlate(events,revision,now=None,grace=45):
    current=timestamp(now or utcnow());groups=defaultdict(list);findings=[]
    def add(code,origin,obs,trace=None):
        ids=sorted(x.event_id for x in obs)
        findings.append({"finding_id":uuid_for(code,origin,trace or "-",*ids),"code":code,"severity":SEVERITY[code],"origin":origin,"trace_id":trace,"evidence_ids":ids})
    for obs in events:
        p=obs.payload
        if isinstance(p,Probe):add(p.code,obs.origin,[obs],obs.trace)
        elif isinstance(p,RevisionCheck):
            if p.observed!=p.expected:add("policy_drift",obs.origin,[obs])
        else:groups[(obs.origin,obs.trace)].append(obs)
    for (origin,trace),rows in groups.items():
        pe=[x for x in rows if isinstance(x.payload,Pep)]
        receipts=[x for x in rows if isinstance(x.payload,Receipt)]
        decisions=[x for x in pe if x.payload.event.event_type=="authorization_decision"]
        rejected=[x for x in pe if x.payload.event.event_type=="request_rejected"]
        outcomes=[x for x in pe if x.payload.event.event_type=="execution_outcome"]
        pending=(current-max(timestamp(x.observed_at) for x in rows)).total_seconds()<grace
        if any(x.payload.event.policy_revision is not None and x.payload.event.policy_revision!=revision for x in pe):add("policy_drift",origin,rows,trace)
        if len(decisions)>1 or len(outcomes)>1 or len(rejected)>1 or (rejected and (decisions or outcomes)):
            add("decision_conflict",origin,rows,trace);continue
        if rejected:
            add("request_rejected",origin,rows,trace)
            if receipts:add("unexpected_execution",origin,rows,trace)
            continue
        if not decisions:
            if not pending:add("correlation_gap",origin,rows,trace)
            continue
        d=decisions[0].payload.event
        if d.decision in ("deny","indeterminate"):
            add("authorization_denied" if d.decision=="deny" else "policy_unavailable",origin,rows,trace)
            if receipts or outcomes:add("unexpected_execution",origin,rows,trace)
            continue
        if d.decision!="allow" or d.reason_code!="explicit_allow" or not d.principal or not d.resource or not d.operation or d.policy_revision!=revision:
            add("decision_conflict",origin,rows,trace)
            if receipts:add("unexpected_execution",origin,rows,trace)
            continue
        if len(receipts)>1:add("unexpected_execution",origin,rows,trace);continue
        if not outcomes:
            if not pending:add("correlation_gap",origin,rows,trace)
            continue
        x=outcomes[0].payload.event
        if (x.principal,x.resource,x.operation,x.policy_revision)!=(d.principal,d.resource,d.operation,d.policy_revision):
            add("decision_conflict",origin,rows,trace);continue
        if x.execution_outcome=="unknown":
            add("backend_unknown",origin,rows,trace);continue
        if not receipts:
            if not pending:add("correlation_gap",origin,rows,trace)
            continue
        r=receipts[0].payload.event
        if x.execution_outcome=="success" and x.reason_code=="backend_success" and x.http_status==200 and x.backend_event_id==r.event_id and (r.resource,r.operation)==(d.resource,d.operation):
            add("authorized_execution",origin,rows,trace)
        else:add("unexpected_execution",origin,rows,trace)
    return sorted(findings,key=lambda r:(r["origin"],r["code"],r["finding_id"]))
