#!/usr/bin/env python3
"""Capstone validator. No deploy, write, repair, policy mutation or model call."""
import argparse,sys,subprocess,secrets,os
from pathlib import Path
from datetime import timedelta
HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/"src"))
from p10_assurance.core import *
from p10_assurance.live import *
from p10_assurance.reporting import *

def out(path,d):
    p=Path(path)
    require(not any(x.exists() for x in (p,side(p),p.with_suffix(".md"),p.with_suffix(".xml"),p.with_suffix(".html"))),"Fresh report paths required")
    write(p,d);presentation(p,d)
    for c in d["checks"]: print(c["status"],c["id"],c["scope"],c["detail"])
    print("Gate12",d["phase"],d["status"])
    return 0 if d["status"]=="PASS" else 2 if d["status"]=="FAIL" else 3

def mock(a,root):
    p=Path(a.report).absolute();art=p.parent/(p.stem+"-artifacts");art.mkdir(parents=True,exist_ok=False)
    checks=[];child={};code=code_digest(root)
    def own():
        r=subprocess.run([sys.executable,"-m","unittest","discover","-s",str(HERE/"tests"),"-v"],cwd=HERE,timeout=120)
        require(r.returncode==0,"Assurance unit tests failed")
        return "Gate12 regression suite passed"
    check(checks,"assurance-unit-tests","mock",own)
    def ten():
        h,d=run_validator(root,"10","fixture",a.gate10_python,art/"gate10.json")
        child["10"]=h;return fixture_report(d)
    check(checks,"gate10-fixture-negative-tests","mock",ten)
    def eleven():
        h,d=run_validator(root,"11","mock",a.gate11_python,art/"gate11.json")
        outcome_checks(d,"11","mock",("unit-tests","mock-review"))
        require(d["facts"]["provider"]=="mock" and d["analysis"]["source_verdict"]=="TEST_ONLY" and d["analysis"]["execution_authorized"] is False,"Fixture classification")
        child["11"]=h;return "Gate11 real framework unit/fault/review tests, synthetic provider"
    check(checks,"gate11-provider-faults-and-recovery","mock",eleven)
    return out(p,payload("mock",checks,code,children=child))

def begin(a,root):
    session=Path(a.session).absolute()
    require(not session.exists(),"New session directory required")
    chain=lineage(root,9);ctx=context(root)
    require(re.fullmatch(r"[A-Za-z0-9_.@-]{1,80}",a.student),"Student identifier required (not a secret)")
    uid=identity(ctx)
    d={"project":"Project10","gate":"12","phase":"live-session","id":secrets.token_hex(12),"started_at":now().isoformat(),"cluster_uid":uid,
       "student":a.student,"context":ctx,"code_sha256":code_digest(root),"historical_binding":binding(chain)}
    session.mkdir(parents=True,exist_ok=False);write(session/"session.json",d)
    print("Live window opened (2 hours). Start fresh Gate10 Jobs now; capture before cleanup.")
    return 0

def get_session(a,root):
    sp=Path(a.session).absolute();_,s=verified(sp/"session.json")
    require((s["project"],s["gate"],s["phase"])==("Project10","12","live-session"),"Invalid session")
    require(s["context"]==context(root) and s["code_sha256"]==code_digest(root),"Reviewed code/context changed")
    require(binding(lineage(root,9))==s["historical_binding"],"Historical evidence changed")
    require(identity(s["context"])==s["cluster_uid"],"Wrong cluster identity")
    return sp,s

def receipt(sp,s,root,gate,chain,prior=None):
    h,stage=verified(sp/f"gate{gate}-capture.json")
    rh,replay=verified(sp/f"gate{gate}-replay.json")
    outcome_checks(replay,gate,"live",MARKERS[gate])
    if gate=="10":gateway_report(replay)
    else:intel_report(replay,chain["10"]["sha256"])
    equivalent(chain[gate]["report"],replay,gate)
    stage_link(stage,gate,s,chain,rh,prior)
    action=stage.get("assessment_job","start")
    require(action in ("start","resume") and [j["name"] for j in stage["jobs"]]==stage_names(root,gate,action),"Incorrect stage job inventory")
    require(instant(chain[gate]["report"]["timestamp"])<=instant(replay["timestamp"])<=instant(stage["captured_at"]),"Replay time invalid")
    return h,stage

def capture(a,root):
    sp,s=get_session(a,root);gate="10" if a.command=="capture-gateway" else "11"
    chain=lineage(root,int(gate));checks=[];detail={};p=sp/f"gate{gate}-capture.json"
    require(not p.exists() and not side(p).exists() and not (sp/f"gate{gate}-replay.json").exists(),"Use a fresh session")
    def do():
        ph=None;prior=None
        if gate=="11":
            ph,prior=receipt(sp,s,root,"10",{g:v for g,v in chain.items() if int(g)<=10})
        j=jobs(s["context"],stage_names(root,gate,getattr(a,"assessment_job","start")))
        lower=prior["captured_at"] if prior else None
        verify_window(s,j,chain[gate]["report"]["timestamp"],now().isoformat(),lower)
        pre=snapshot(s["context"])
        if prior:require(pre==prior["snapshot_sha256"],"Operational resource or pod drift since gateway capture")
        args=gateway_args(root,a) if gate=="10" else intelligence_args(root,a)
        rh,replay=run_validator(root,gate,"live",a.python,sp/f"gate{gate}-replay.json",args)
        if gate=="10":gateway_report(replay)
        else:intel_report(replay,chain["10"]["sha256"])
        equivalent(chain[gate]["report"],replay,gate)
        require(jobs(s["context"],stage_names(root,gate,getattr(a,"assessment_job","start")))==j,"Job identity/window changed")
        require(snapshot(s["context"])==pre and identity(s["context"])==s["cluster_uid"],"Cluster drift during independent replay")
        captured=now().isoformat();verify_window(s,j,chain[gate]["report"]["timestamp"],captured,lower)
        detail.update({"session_id":s["id"],"gate":gate,"phase":"live","captured_at":captured,"code_sha256":s["code_sha256"],
           "source_binding":binding(chain),"replay_sha256":rh,"cluster_uid":s["cluster_uid"],"snapshot_sha256":pre,"jobs":j,
           "prior_stage_sha256":ph,"lower_bound":lower,"assessment_job":getattr(a,"assessment_job","start"),"exit_code":0})
        return "Independent validator PASS; fresh owned jobs, identical facts, stable operational snapshot"
    check(checks,"independent-live-replay","fresh_live",do)
    status=result(checks);write(p,{"project":"Project10","gate":gate,"phase":"live","status":status,"checks":checks,**detail})
    print("Capture",gate,status,checks[0]["detail"])
    return 0 if status=="PASS" else 2 if status=="FAIL" else 3

def mock_proof(root,p):
    p=Path(p).absolute();h,d=verified(p)
    require((d["project"],d["gate"],d["phase"],d["status"])==("Project10","12","mock","PASS"),"Passing mock exercise required")
    require(d["code_sha256"]==code_digest(root),"Mock tests ran against different code")
    require({x["id"] for x in d["checks"]}=={"assurance-unit-tests","gate10-fixture-negative-tests","gate11-provider-faults-and-recovery"} and all(x["status"]=="PASS" and x["scope"]=="mock" for x in d["checks"]),"Mock checks missing")
    art=p.parent/(p.stem+"-artifacts")
    for g,phase in (("10","fixture"),("11","mock")):
        hh,r=verified(art/f"gate{g}.json")
        require(hh==d["children"][g],"Mock child evidence hash mismatch")
        outcome_checks(r,g,phase)
        if g=="10":fixture_report(r)
        else:
            outcome_checks(r,"11","mock",("unit-tests","mock-review"))
            require(r["facts"]["provider"]=="mock" and r["analysis"]["source_verdict"]=="TEST_ONLY","Incorrect mock scope")
    return h

FINAL_IDS={"historical-lineage","mock-negative-and-recovery","fresh-gateway","fresh-intelligence","final-operational-drift"}
def final(a,root):
    checks=[];data={};code=None
    def history():
        nonlocal code
        sp,s=get_session(a,root);code=s["code_sha256"];chain=lineage(root,11)
        data.update(sp=sp,s=s,chain=chain)
        return "Eleven linked accepted reports, config hashes, required tests; Gate01–09 historical incl. rekey, CRL, PKI outage, CNI, RBAC and admission"
    check(checks,"historical-lineage","historical_live",history)
    def mockcheck():
        data["mock"]=mock_proof(root,a.mock_report)
        return "Actual local fixture/recovery suites PASS, never used as live proof"
    check(checks,"mock-negative-and-recovery","mock",mockcheck)
    def gw():
        c={g:v for g,v in data["chain"].items() if int(g)<=10}
        h,r=receipt(data["sp"],data["s"],root,"10",c)
        data.update(gh=h,gw=r)
        return gateway_report(c["10"]["report"])
    check(checks,"fresh-gateway","fresh_live",gw)
    def ai():
        h,r=receipt(data["sp"],data["s"],root,"11",data["chain"],data["gh"])
        require(r["lower_bound"]==data["gw"]["captured_at"],"Incorrect stage order")
        require(r["snapshot_sha256"]==data["gw"]["snapshot_sha256"],"Operational drift between captures")
        data.update(ah=h,ai=r)
        return intel_report(data["chain"]["11"]["report"],data["chain"]["10"]["sha256"])
    check(checks,"fresh-intelligence","fresh_live",ai)
    def drift():
        s=data["s"];require(instant(data["ai"]["captured_at"])<=now()<=instant(s["started_at"])+timedelta(hours=2),"Assessment window expired")
        require(identity(s["context"])==s["cluster_uid"] and snapshot(s["context"])==data["ai"]["snapshot_sha256"],"Operational drift after capture")
        return "Same cluster, namespace/deployment/service/NetworkPolicy/limit/quota and operational Pod snapshot"
    check(checks,"final-operational-drift","fresh_inventory",drift)
    return out(Path(a.report),payload("live",checks,code,session_id=data.get("s",{}).get("id"),source_binding=binding(data["chain"]) if "chain" in data else {},
            stage_hashes={"10":data.get("gh"),"11":data.get("ah")},mock_sha256=data.get("mock"),
            snapshot_sha256=data.get("ai",{}).get("snapshot_sha256")))

def signoff(a,root):
    sp,s=get_session(a,root);h,d=verified(a.report)
    require((d["project"],d["gate"],d["phase"],d["status"],d["session_id"])==("Project10","12","live","PASS",s["id"]),"Only passing live report from session eligible")
    require(d["code_sha256"]==s["code_sha256"] and {x["id"] for x in d["checks"]}==FINAL_IDS and len(d["checks"])==len(FINAL_IDS) and all(x["status"]=="PASS" for x in d["checks"]),"Incomplete final checks")
    require(d.get("human_signoff")=="PENDING" and d.get("aws")=="NOT_TESTED" and d.get("residuals")==list(RESIDUALS),"Report classification/residual drift")
    chain=lineage(root,11);require(binding(chain)==d["source_binding"],"Final source binding changed")
    g,gr=receipt(sp,s,root,"10",{k:v for k,v in chain.items() if int(k)<=10});i,ir=receipt(sp,s,root,"11",chain,g)
    require(ir["lower_bound"]==gr["captured_at"],"Incorrect stage order")
    require(d["stage_hashes"]=={"10":g,"11":i} and gr["snapshot_sha256"]==ir["snapshot_sha256"]==d["snapshot_sha256"],"Stage binding changed")
    require(mock_proof(root,a.mock_report)==d["mock_sha256"],"Mock record changed")
    require(instant(ir["captured_at"])<=instant(d["timestamp"])<=now()<=instant(s["started_at"])+timedelta(hours=2),"Signoff window expired")
    require(snapshot(s["context"])==d["snapshot_sha256"],"Operational snapshot changed")
    require(re.fullmatch(r"[A-Za-z0-9_.@-]{1,80}",a.reviewer) and a.reviewer.casefold()!=s["student"].casefold(),"Independent named reviewer required")
    require(80<=a.speechops_score<=100 and a.no_critical_misconceptions and a.accept_residuals,"SpeechOPS and residual review required")
    require(sys.stdin.isatty() and input("Instructor: after manually verifying evidence, type ACCEPT-BOUNDED-LAB: ")=="ACCEPT-BOUNDED-LAB","Human approval absent")
    require(instant(s["started_at"])+timedelta(hours=2)>=now(),"Signoff window expired during confirmation")
    require(identity(s["context"])==s["cluster_uid"] and snapshot(s["context"])==d["snapshot_sha256"],"Operational drift during review")
    require(now()<=instant(s["started_at"])+timedelta(hours=2),"Signoff window expired")
    write(sp/"signoff.json",{"project":"Project10","gate":"12","session_id":s["id"],"report_sha256":h,"reviewer":a.reviewer,
        "speechops_score":a.speechops_score,"no_critical_misconceptions":True,"accepted_residuals":list(RESIDUALS),"timestamp":now().isoformat(),
        "decision":"ACCEPTED_BOUNDED_LAB","aws":"NOT_TESTED","scope":"Human-recorded approval, not cryptographic signature or certification"})
    print("Instructor acceptance recorded; no automation performed.")
    return 0

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--project-dir",default=str(HERE.parent));sub=p.add_subparsers(dest="command",required=True)
    m=sub.add_parser("mock");m.add_argument("--gate10-python",required=True);m.add_argument("--gate11-python",required=True);m.add_argument("--report",required=True)
    b=sub.add_parser("begin");b.add_argument("--session",required=True);b.add_argument("--student",required=True)
    g=sub.add_parser("capture-gateway");i=sub.add_parser("capture-intelligence")
    for q in (g,i):q.add_argument("--session",required=True);q.add_argument("--python",required=True)
    for arg in ("public","leaves","fresh-leaves","new-leaves","directory"):g.add_argument("--"+arg,required=True)
    i.add_argument("--image",required=True);i.add_argument("--storage-class",required=True);i.add_argument("--assessment-job",choices=("start","resume"),default="start")
    f=sub.add_parser("final");s=sub.add_parser("signoff")
    for q in (f,s):q.add_argument("--session",required=True);q.add_argument("--report",required=True);q.add_argument("--mock-report",required=True)
    s.add_argument("--reviewer",required=True);s.add_argument("--speechops-score",required=True,type=int);s.add_argument("--no-critical-misconceptions",action="store_true");s.add_argument("--accept-residuals",action="store_true")
    a=p.parse_args();root=Path(a.project_dir).resolve()
    require(HERE.parent==root,"Extract gate12 beside reviewed Gate01–11 folders; run that copy")
    return {"mock":mock,"begin":begin,"capture-gateway":capture,"capture-intelligence":capture,"final":final,"signoff":signoff}[a.command](a,root)
if __name__=="__main__":
    try:raise SystemExit(main())
    except Failed as e:print("FAIL:",e,file=sys.stderr);raise SystemExit(2)
    except Exception as e:print("INCONCLUSIVE:",type(e).__name__,"inspect local configuration/evidence",file=sys.stderr);raise SystemExit(3)
