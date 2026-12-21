#!/usr/bin/env python3
"""Independent verifier of Gate11 run evidence; live is never inferred from mock tests."""
import argparse,json,sys,subprocess,hashlib
from pathlib import Path
from datetime import datetime,timezone
from tempfile import TemporaryDirectory
HERE=Path(__file__).resolve().parents[1];sys.path.insert(0,str(HERE/"src"))
from p10_intel.contracts import *
from p10_intel.evidence import require,synthetic,sha,read
from p10_intel.deployment import *
from p10_intel.providers import MockProvider
from p10_intel.workflow import execute,validate_report
from p10_intel.presentation import outputs
def subset(w,a):
    if isinstance(w,dict):return isinstance(a,dict) and all(k in a and subset(v,a[k]) for k,v in w.items())
    if isinstance(w,list):return isinstance(a,list) and len(w)==len(a) and all(subset(x,y) for x,y in zip(w,a))
    return w==a
def safe_spec(w,a):
    require(subset(w,a),"Job/Pod specification drift")
    require(not any(a.get(k) for k in ("hostNetwork","hostPID","hostIPC","initContainers","ephemeralContainers")),"Unexpected privilege")
    c=a["containers"][0];require(not c.get("envFrom") and not c.get("securityContext",{}).get("privileged") and c["securityContext"].get("procMount") in (None,"Default"),"Unsafe container")
    # Kube may inject benign default fields but no unexpected env, mounts or volumes.
    require(c.get("env")==w["containers"][0]["env"],"Unexpected container environment")
def extract_report(stdout,spec):
    rows=[]
    for line in stdout.splitlines():
        try:r=json.loads(line)
        except ValueError:continue
        if isinstance(r,dict) and r.get("event")=="gate11_result":rows.append(r)
    require(len(rows)==1,"Exactly one result record required")
    return validate_report(rows[0]["report"],spec)
def audit(g1,expected,spec,dataplane):
    from validate_gate01 import kget,run
    name=expected["metadata"]["name"];ns=expected["metadata"]["namespace"]
    job=kget(g1,"job",name,ns);want=expected["spec"];actual=job["spec"]
    require(subset(expected["metadata"]["labels"],job["metadata"]["labels"]) and actual.get("backoffLimit")==0 and actual.get("activeDeadlineSeconds")==480,"Job metadata drift")
    safe_spec(want["template"]["spec"],actual["template"]["spec"])
    require(job["status"].get("succeeded")==1 and not job["status"].get("failed",0) and job["status"].get("completionTime"),"Job not successfully complete")
    pods=[p for p in kget(g1,"pods",ns=ns)["items"] if any(x.get("uid")==job["metadata"]["uid"] for x in p["metadata"].get("ownerReferences",[]))]
    require(len(pods)==1,"Expected one owned pod");pod=pods[0]
    require(subset(want["template"]["metadata"]["labels"],pod["metadata"]["labels"]),"Pod label drift")
    safe_spec(want["template"]["spec"],pod["spec"])
    sts=pod["status"]["containerStatuses"]
    require(pod["status"]["phase"]=="Succeeded" and len(sts)==1 and sts[0]["restartCount"]==0 and sts[0]["state"]["terminated"]["exitCode"]==0,"Pod execution not verified")
    require(sts[0]["imageID"].endswith(want["template"]["spec"]["containers"][0]["image"].split("@")[1]),"Actual image digest mismatch")
    verify_policy(g1,kget(g1,"networkpolicy",ns=NS)["items"],dataplane,pod["metadata"]["labels"])
    r=run(["kubectl","--context",g1.context,"-n",ns,"logs",pod["metadata"]["name"],"-c","intel"])
    require(r.returncode==0,"Pod logs unavailable")
    return extract_report(r.stdout,spec)
def live(a,checks):
    spec=RunSpec.model_validate_json(read(a.spec))
    g1,records,e=lineage(a.project_dir)
    require(spec.evidence==e and spec.provider==config_for(g1),"Spec not derived from accepted Gate10 evidence/approved provider")
    facts=preflight(g1,records[9][1]["facts"],{**LABELS,"p10-g11-run":spec.run_id})
    checks.append({"check":"evidence-lineage-isolated-inference-profile","status":"PASS","detail":"All 10 source reports linked; current GKE WIF, RBAC, namespace, exact inference-policy checks"})
    manifests=make_manifest(g1,spec,a.image,a.storage_class,facts["autopilot"])
    from validate_gate01 import kget
    cm,pvc=manifests["00-input.json"]
    cur=kget(g1,"configmap",cm["metadata"]["name"],NS)
    require(cur.get("immutable") is True and cur["data"]==cm["data"],"Immutable input drift")
    cur=kget(g1,"pvc",pvc["metadata"]["name"],NS)
    require(subset(pvc["spec"],cur["spec"]) and cur["status"]["phase"]=="Bound","Checkpoint storage mismatch")
    initial=audit(g1,manifests["01-start.json" if a.assessment_job=="start" else "04-resume.json"][0],spec,facts["dataplane_v2"])
    final=audit(g1,manifests["02-acknowledge.json"][0],spec,facts["dataplane_v2"])
    require(initial.status=="AWAITING_REVIEW" and final.status=="ACKNOWLEDGED","Review not completed")
    require(initial.model_copy(update={"status":"ACKNOWLEDGED"})==final,"Checkpoint review changed facts or analysis")
    checks.append({"check":"vertex-specialists-checkpoint-review","status":"PASS","detail":"Five validated scoped Vertex results, resumed review unchanged; no execution authorization"})
    return final,spec,{"gate10_evidence_sha256":e.source_sha256,"run_binding":spec.binding,"provider":"vertex","inference_only_policy":True,"review":"acknowledged","provider_attempts":final.provider_attempts,"execution_authorized":False}
def mock(a,checks):
    spec=RunSpec(run_id="000000000001",evidence=synthetic(),provider=ProviderConfig(provider="mock",cloud="local",model_id="fixture"))
    proc=subprocess.run([sys.executable,"-m","unittest","discover","-s",str(HERE/"tests"),"-v"],cwd=HERE,timeout=180)
    require(proc.returncode==0,"Unit tests failed")
    checks.append({"check":"unit-tests","status":"PASS","detail":"Actual CrewAI and LangGraph with local provider fixtures"})
    with TemporaryDirectory() as td:
        p=MockProvider();state=Path(td)
        first=execute(spec,state,p);require(first.status=="AWAITING_REVIEW" and len(p.calls)==5,"Mock review missing")
        report=execute(spec,state,MockProvider(),"acknowledge");require(report==first.model_copy(update={"status":"ACKNOWLEDGED"}),"Checkpoint changed")
    checks.append({"check":"mock-review","status":"PASS","detail":"Synthetic incident analyzed and reviewed across reopened checkpoint"})
    return report,spec,{"provider":"mock","execution_authorized":False}
def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest="phase",required=True);m=sub.add_parser("mock");l=sub.add_parser("live")
    for q in (m,l):q.add_argument("--report",required=True)
    l.add_argument("--spec",required=True);l.add_argument("--project-dir",default=str(HERE.parent));l.add_argument("--image",required=True);l.add_argument("--storage-class",required=True);l.add_argument("--assessment-job",choices=("start","resume"),default="start")
    a=p.parse_args();path=Path(a.report);side=path.with_suffix(path.suffix+".sha256")
    require(not path.exists() and not side.exists() and not (path.parent/(path.stem+"-outputs")).exists(),"Fresh evidence path and output directory required")
    checks=[];detail={};result=None;spec=None
    try:
        result,spec,detail=(mock if a.phase=="mock" else live)(a,checks)
        outputs(path.parent/(path.stem+"-outputs"),result,spec)
    except (ValueError,AssertionError) as exc:checks.append({"check":"validation","status":"FAIL","detail":type(exc).__name__+"; inspect reviewed configuration/logs locally"})
    except Exception as exc:checks.append({"check":"validation","status":"INCONCLUSIVE","detail":type(exc).__name__+"; inspect locally"})
    status="PASS" if checks and all(c["status"]=="PASS" for c in checks) else "FAIL" if any(c["status"]=="FAIL" for c in checks) else "INCONCLUSIVE"
    payload={"project":"Project10","gate":"11","phase":a.phase,"status":status,"timestamp":datetime.now(timezone.utc).isoformat(),
             "config_sha256":sha(a.spec) if a.phase=="live" and Path(a.spec).is_file() else digest(spec.model_dump(mode="json")) if spec else None,
             "gate10_evidence_sha256":detail.get("gate10_evidence_sha256"),"facts":detail,"checks":checks,
             "analysis":result.model_dump(mode="json") if result else None}
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("x") as f:f.write(json.dumps(payload,indent=2)+"\n")
    with side.open("x") as f:f.write(hashlib.sha256(path.read_bytes()).hexdigest()+"  "+path.name+"\n")
    print("Gate11",a.phase,status)
    return 0 if status=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
