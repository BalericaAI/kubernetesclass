#!/usr/bin/env python3
"""Independent replay + evidence correlation. Fixture PASS is not a live PASS."""
import argparse, asyncio, hashlib, json, sys
from pathlib import Path
from datetime import datetime,timezone
from importlib.metadata import version
from pydantic import BaseModel,ConfigDict,Field
from typing import Literal
from fixture_harness import CASES,run_suite
HERE=Path(__file__).resolve().parents[1]
class Threat(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    id:str=Field(pattern=r"^T\d{2}$")
    stride:list[Literal["S","T","R","I","D","E"]]
    owasp:list[str]
    boundary:str
    threat:str
    control:str
    priority:Literal["high","medium","low"]
    owner:str
    fixture:list[str]
    live:list[str]
    predecessor:list[str]
    residual:str
    deferred:bool=False

def check_register():
    data=json.loads((HERE/"config/threats.json").read_text())
    threats=[Threat.model_validate(x) for x in data]
    assert len({t.id for t in threats})==len(threats)
    assert {x for t in threats for x in t.stride}==set("STRIDE")
    assert {x for t in threats for x in t.owasp}=={f"LLM{i:02}:2025" for i in range(1,11)}
    valid={c.id for c in CASES}
    assert {x for t in threats for x in t.fixture}==valid
    live={"LIVE-TLS-SDK","LIVE-OAUTH","LIVE-CNI","LIVE-EXPOSURE","LIVE-RECEIPTS"}
    assert {x for t in threats for x in t.live}==live
    for t in threats:
        assert t.owner and t.residual and t.control
        assert t.fixture or t.live or t.predecessor or t.deferred
    return threats
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def append(checks,name,detail):checks.append({"check":name,"status":"PASS","detail":detail})
def live(a,checks):
    from gate10_common import state,inspect,lifetime,probes,g9,ACTORS,ACTIVE_SECRETS,fingerprint,OBS,GW_NS,MCP_NS,NAMES,kget,require,run,records,audit_job,correlate,ok,safe_pod,subset
    g1,g2,cfg,facts,certs,per,prior,post,refresh,directory,h9=state(a,checks)
    lifetime(certs,1)
    inspect(g1,checks,per,post,True)
    snap=g9.snapshot(g1,facts);manifest=probes(cfg,g1,g2,snap,certs,directory,facts)
    for o in manifest["00-config.json"]:
        m=o["metadata"];cur=kget(g1,o["kind"].lower(),m["name"],m["namespace"])
        if o["kind"]=="ServiceAccount":
            require(cur.get("automountServiceAccountToken") is False and not cur["metadata"].get("annotations",{}).get("iam.gke.io/gcp-service-account"),"Unexpected probe identity")
        else:require(cur.get("immutable") is True and cur["data"]==o["data"],"Probe code/endpoint drift")
    # Inspect exact job and Pod specs and collect immutable run-bound logs.
    data=[];start_times=[]
    for actor,key in (("falcon","01-falcon.json"),("lindworm","02-lindworm.json")):
        j=manifest[key][0];meta=j["metadata"];cur=kget(g1,"job",meta["name"],meta["namespace"])
        start_times.append(cur["status"]["startTime"])
        rows=audit_job(g1,j,cfg,checks)
        data.append((actor,rows))
    # A separate workload with an approved label would undermine this controlled assessment.
    for ns in NAMES:
        expected_deps=[o for o in post if o["kind"]=="Deployment" and o["metadata"]["namespace"]==ns]
        expected_jobs=[j for k in ("01-falcon.json","02-lindworm.json") for j in manifest[k] if j["metadata"]["namespace"]==ns]
        pods=kget(g1,"pods",ns=ns)["items"]
        require(len(pods)==len(expected_deps)+len(expected_jobs),"Unexpected workload inventory")
        require(all(p["spec"].get("automountServiceAccountToken") is False and not p["spec"].get("hostNetwork") and not p["spec"].get("ephemeralContainers") for p in pods),"Unexpected Pod privileges")
    start=min(start_times)
    def logs(ns,dep):
        r=run(["kubectl","--context",g1.context,"-n",ns,"logs","deployment/"+dep,"--since-time="+start])
        require(r.returncode==0,"Runtime logs unavailable")
        return records(r.stdout)
    gw=logs(GW_NS,"mcp-gateway");mcp=logs(MCP_NS,"mcp-server")
    backend=logs("p10-falcon","falcon")+logs("p10-lindworm","lindworm")
    receipts=[];decisions=[];ids=[];results=[]
    for actor,rows in data:
        principal=next(p.model_dump() for p in directory.principals if p.client_id==ACTORS[actor][0])
        result=correlate(rows,gw,mcp,backend,actor,principal,facts["policy_revision"],snap,fingerprint(certs["upstream-client"]))
        results.append(result);receipts+=result["receipt_ids"];decisions+=result["decision_ids"];ids+=result["gateway_request_ids"]
    require(len(set(ids))==12 and len(set(receipts))==4 and len(set(decisions))==8,"Duplicate cross-run evidence")
    for event,key,want,source in (("policy_decision","decision_id",decisions,mcp),("policy_dispatch","decision_id",[r["decision_id"] for r in mcp if r.get("event")=="policy_decision" and r.get("allow") is True],mcp),("policy_receipt","receipt_id",receipts,mcp),("tool_dispatch","request_id",receipts,mcp),("backend_operation","request_id",receipts,backend)):
        actual=[r.get(key) for r in source if r.get("event")==event]
        require(len(actual)==len(want) and set(actual)==set(want),"Unexpected decision/dispatch inventory: "+event)
    require(g9.snapshot(g1,facts)==snap,"Endpoint drift during examination")
    append(checks,"live-correlation","12 tool/OAuth requests; 8 policy decisions; exactly 4 authorized receipts; 32 TCP observations")
    return {"gate09_evidence_sha256":h9,"policy_revision":facts["policy_revision"],"infrastructure_leaf_fingerprints":{k:fingerprint(certs[k]) for k in ACTIVE_SECRETS},"results":results,"fresh_live_controls":["LIVE-TLS-SDK","LIVE-OAUTH","LIVE-CNI","LIVE-EXPOSURE","LIVE-RECEIPTS"],"prior_only_controls":["Gate09 full CNI matrix","Gate09 IAM/RBAC/admission","Gate09 rate/body/timeout","Gate08 actual rotation/revocation/outage","Gate07 actual policy fault testing"]}

def main():
    if not __debug__:raise SystemExit("Do not run with python -O: assertions are required.")
    # Lazy cloud imports only for the live subcommand.
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest="phase",required=True)
    f=sub.add_parser("fixture");f.add_argument("--report",required=True)
    l=sub.add_parser("live");l.add_argument("--report",required=True)
    from gate10_common import options
    options(l)
    a=p.parse_args();path=Path(a.report);side=path.with_suffix(path.suffix+".sha256")
    if path.exists() or side.exists():raise SystemExit("Use a fresh report path")
    checks=[];facts={};rows=[]
    try:
        threats=check_register();append(checks,"traceability",f"{len(threats)} typed threats, all STRIDE and OWASP LLM 2025 IDs, exact fixture/live IDs")
        rows=asyncio.run(run_suite())
        checks.extend({"check":r["id"],"status":r["status"],"detail":r.get("observed_reason",r.get("error"))} for r in rows)
        if a.phase=="live" and all(c["status"]=="PASS" for c in checks):facts=live(a,checks)
    except (ValueError,AssertionError) as exc:
        checks.append({"check":"validation","status":"FAIL","detail":type(exc).__name__+"; inspect locally"})
    except Exception as exc:
        checks.append({"check":"validation","status":"INCONCLUSIVE","detail":type(exc).__name__+"; inspect locally"})
    status="FAIL" if any(c["status"]=="FAIL" for c in checks) else "PASS" if checks and all(c["status"]=="PASS" for c in checks) else "INCONCLUSIVE"
    payload={"project":"Project10","gate":"10","phase":a.phase,"status":status,"timestamp":datetime.now(timezone.utc).isoformat(),
       "scope":"ASGI fixture, no live TLS/SDK/OPA" if a.phase=="fixture" else "fresh bounded GKE regression plus local fixtures; prior evidence separately identified",
       "config_sha256":sha(a.gate10_config) if a.phase=="live" else sha(HERE/"config/threats.json"),
       "gate09_evidence_sha256":facts.get("gate09_evidence_sha256"),"threat_register_sha256":sha(HERE/"config/threats.json"),"facts":facts,"fixture_cases":rows,
       "runtime_versions":{name:version(name) for name in ("mcp","uvicorn","pydantic","cryptography","httpx","pyjwt")},"checks":checks}
    path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(payload,indent=2)+"\n");side.write_text(sha(path)+"  "+path.name+"\n")
    for c in checks:print(c["status"],c["check"],c["detail"])
    print("Gate10",a.phase,status);return 0 if status=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
