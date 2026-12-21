#!/usr/bin/env python3
"""Read-only live assurance. PASS requires actual completed jobs and correlated receipts."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from p10_mcp.client import EXPECTED_CHECKS
from p10_mcp.contracts import INPUTS
from p10_mcp.server import SDK_VERSION, PROTOCOL
from gate02_common import NET, MCP, NAMES, gate01_guard, groups, load_settings

def records(stdout):
    result=[]
    for line in stdout.splitlines():
        try: item=json.loads(line)
        except ValueError: continue
        if isinstance(item,dict):result.append(item)
    return result

def verify_traces(traces, mcp_records, backend_records):
    """Require one coherent receipt chain per invocation; no rejected dispatch."""
    if not isinstance(traces,list) or len(traces)!=19:return False
    ids=set()
    counts={"success":0,"rejected":0}
    for trace in traces:
        if set(trace)!={"request_id","operation","kingdom","outcome"}:return False
        rid=trace["request_id"];op=trace["operation"];kingdom=trace["kingdom"];outcome=trace["outcome"]
        try:
            if str(uuid.UUID(rid,version=4))!=rid:return False
        except (ValueError,TypeError,AttributeError):return False
        if rid in ids or outcome not in counts:return False
        ids.add(rid);counts[outcome]+=1
        m=[r for r in mcp_records if r.get("request_id")==rid]
        b=[(k,r) for k,rs in backend_records.items() for r in rs if r.get("request_id")==rid]
        if outcome=="success":
            if op not in INPUTS or kingdom not in ("falcon","lindworm") or len(m)!=2 or len(b)!=1:return False
            if any(r.get("operation")!=op or r.get("kingdom")!=kingdom for r in m):return False
            if {(r.get("event"),r.get("outcome"),r.get("reason")) for r in m} != {
                ("tool_dispatch","attempt","gate02_simulation_only"),("tool_decision","success","validated_receipt")}:return False
            k,r=b[0]
            if (k,r.get("event"),r.get("operation"),r.get("kingdom"),r.get("outcome"),r.get("reason")) != (
                kingdom,"backend_operation",op,kingdom,"success","simulated"):return False
        else:
            if kingdom!="unknown" or op not in {*INPUTS,"unknown"} or b or len(m)!=1:return False
            r=m[0]
            if (r.get("event"),r.get("operation"),r.get("kingdom"),r.get("outcome"),r.get("reason")) != (
                "tool_decision",op,"unknown","rejected","unknown_tool" if op=="unknown" else "invalid_arguments"):return False
    return counts=={"success":14,"rejected":5}

def subset(expected, actual):
    if isinstance(expected,dict):
        return isinstance(actual,dict) and all(k in actual and subset(v,actual[k]) for k,v in expected.items())
    if isinstance(expected,list):
        return isinstance(actual,list) and len(expected)==len(actual) and all(subset(x,y) for x,y in zip(expected,actual))
    return expected==actual

def safe_pod(expected, actual):
    if not subset(expected,actual) or actual.get("initContainers") or actual.get("ephemeralContainers") or any(actual.get(k) for k in ("hostNetwork","hostPID","hostIPC")):
        return False
    c=actual["containers"][0]
    return not any(c.get(k) for k in ("env","envFrom","command")) and not c["securityContext"].get("privileged")

def live(g1,cfg,checks,manifest,facts):
    from validate_gate01 import baseline, kget, report_check, run, Unavailable, ok
    # The same baseline checks all nine namespaces, including no unexpected additive allow policies.
    baseline(g1,checks,{"00-setup.json":manifest["00-policies.json"]},live=True)
    if not ok(checks):return
    probe_results={}; times={}
    def log(kind,name,ns):
        result=run(["kubectl","--context",g1.context,"logs",f"{kind}/{name}","-n",ns,"--tail=400"])
        if result.returncode:raise Unavailable("Logs unavailable")
        return records(result.stdout)
    for objects in manifest.values():
        for obj in objects:
            kind=obj["kind"];ns=obj["metadata"]["namespace"];name=obj["metadata"]["name"]
            if kind=="NetworkPolicy":continue
            def verify(kind=kind,ns=ns,name=name,obj=obj):
                item=kget(g1,kind.lower(),name,ns);spec=item["spec"];want=obj["spec"]
                if kind=="Service":
                    return subset(want,spec) and not spec.get("externalIPs") and not spec.get("externalName") and not any(p.get("nodePort") for p in spec["ports"]), "Private ClusterIP with exact workload selector and port"
                if not safe_pod(want["template"]["spec"],spec["template"]["spec"]) or not subset(want["template"]["metadata"]["labels"],spec["template"]["metadata"]["labels"]):
                    return False,"Unexpected pod image, identity, labels or hardening"
                status=item.get("status",{})
                if kind=="Deployment":
                    selector=want["selector"]["matchLabels"]
                    pods=kget(g1,"pods",ns=ns)["items"]
                    selected=[p for p in pods if all(p["metadata"].get("labels",{}).get(k)==v for k,v in selector.items()) and not p["metadata"].get("deletionTimestamp")]
                    good=(len(selected)==1 and safe_pod(want["template"]["spec"],selected[0]["spec"])
                          and any(c.get("type")=="Ready" and c.get("status")=="True" for c in selected[0].get("status",{}).get("conditions",[])))
                    # A running Pod also exposes admission-time additions (e.g. a token volume).
                    return (good and spec["replicas"]==1 and spec["selector"]==want["selector"] and
                            status.get("observedGeneration")==item["metadata"]["generation"] and status.get("readyReplicas")==1
                            and status.get("updatedReplicas")==1 and status.get("availableReplicas")==1), "One ready and current restricted Pod using exact digest"
                mode=want["template"]["spec"]["containers"][0]["args"][0]
                expected_probe={"exercise":"gate02-exercise","denied":"gate02-denied-client","after":"gate02-after"}[mode]
                if status.get("succeeded")!=1 or not status.get("completionTime") or not status.get("startTime") or status.get("failed",0):
                    return False,"Job did not complete successfully"
                if spec.get("backoffLimit")!=0 or spec.get("activeDeadlineSeconds")!=180:return False,"Unexpected probe retry/deadline settings"
                pods=kget(g1,"pods",ns=ns)["items"]
                owned=[p for p in pods if any(o.get("uid")==item["metadata"]["uid"] for o in p["metadata"].get("ownerReferences",[]))]
                if len(owned)!=1 or not safe_pod(want["template"]["spec"],owned[0]["spec"]) or not subset(want["template"]["metadata"]["labels"],owned[0]["metadata"]["labels"]):
                    return False,"Unexpected admitted probe Pod"
                rs=[r for r in log("job",name,ns) if r.get("probe")==expected_probe]
                if len(rs)!=1 or rs[0].get("scope")!="live" or rs[0].get("status")!="PASS":
                    return False,"Expected single successful live probe report"
                r=rs[0];probe_results[mode]=r;times[mode]=(status["startTime"],status["completionTime"])
                if mode=="exercise":
                    good=r.get("sdk")==SDK_VERSION and r.get("protocol")==PROTOCOL and r.get("checks")==dict.fromkeys(EXPECTED_CHECKS,"PASS")
                elif mode=="denied":good=r.get("check")=="mcp_ingress_denied" and r.get("detail")=="TCP timeout"
                else:good=r.get("detail")=="MCP health response"
                return good,"Expected sanitized live probe checks"
            report_check(checks,f"{kind.lower()}-{name}",verify)
    if not ok(checks):return
    report_check(checks,"negative-test-sequence",lambda:(
        times["exercise"][1]<=times["denied"][0] and times["denied"][1]<=times["after"][0],
        "Successful real MCP exercise before blocked client; healthy MCP afterward"))
    def trace_chain():
        traces=probe_results["exercise"]["traces"]
        m=log("deployment","mcp-server",MCP)
        b={k:log("deployment",k,f"p10-{k}") for k in ("falcon","lindworm")}
        valid=verify_traces(traces,m,b)
        if valid:facts["trace_ids"]=[{"request_id":r["request_id"],"kingdom":r["kingdom"],"operation":r["operation"],"outcome":r["outcome"]} for r in traces]
        return valid,"19 exact trace IDs: 14 dispatched with matching backend receipts; 5 rejected without dispatch"
    report_check(checks,"cross-service-trace-correlation",trace_chain)

def main():
    p=argparse.ArgumentParser()
    for a in ("gate01-dir","gate01-config","gate01-report","config","report"):p.add_argument("--"+a,required=True)
    a=p.parse_args();checks=[];facts={};digest=previous=None;cfg=None
    try:
        g1,g1digest,previous,facts=gate01_guard(a.gate01_dir,a.gate01_config,a.gate01_report,checks)
        cfg,digest=load_settings(a.config,g1)
        facts.update({"gate01_config_sha256":g1digest,"run_id":cfg.run_id,"image":cfg.image,
                      "sdk":SDK_VERSION,"protocol":PROTOCOL})
        if all(c["status"]=="PASS" for c in checks):
            live(g1,cfg,checks,groups(cfg,g1),facts)
    except Exception as exc:
        checks.append({"check":"validation","status":"INCONCLUSIVE","detail":type(exc).__name__+"; inspect local configuration and cluster"})
    status="FAIL" if any(c["status"]=="FAIL" for c in checks) else "PASS" if checks and all(c["status"]=="PASS" for c in checks) else "INCONCLUSIVE"
    path=Path(a.report);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps({"project":"Project10","gate":"02","phase":"live","timestamp":datetime.now(timezone.utc).isoformat(),
        "status":status,"config_sha256":digest,"gate01_evidence_sha256":previous,"facts":facts,"checks":checks},indent=2)+"\n")
    path.with_suffix(path.suffix+".sha256").write_text(hashlib.sha256(path.read_bytes()).hexdigest()+"  "+path.name+"\n")
    for c in checks:print(c["status"],c["check"],c["detail"])
    print("GATE 02:",status)
    return 0 if status=="PASS" else 1

if __name__=="__main__":raise SystemExit(main())
