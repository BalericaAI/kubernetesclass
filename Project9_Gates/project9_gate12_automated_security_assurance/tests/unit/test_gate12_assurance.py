"""Gate 12 behavior, no GKE or vendor API calls."""
import unittest,tempfile,json,sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"tests/assurance"))
from schemas import Check,REQUIRED,SPEC,overall,planned_static
from reporting import write_report,verify_run,sha,FILES
from checks.contracts import c,preserved,expected_edge,verify_trace,config12
from checks.live import Live
from checks.local import opa_pin
from all_gates_checker import run_check

def check(phase,ident,status="PASS",planned=None,obs=None):
    title,invariants=SPEC[ident]
    n=(planned_static(phase,ident) or (1 if ident in ("G12-02","G12-13") else 0)) if planned is None else planned
    return Check(check_id=ident,title=title,invariants=invariants,status=status,detail="fixture",samples_planned=n,samples_observed=n if obs is None else obs)
def checks(phase):return [check(phase,i) for i in REQUIRED[phase]]
def u():return str(uuid4())
def edge_fixture(cases):
    rows=[]
    for name,p,r,o,_,_,_,status,app in cases:
        row={"case_id":name,"principal":p,"resource":r,"operation":o,"status":status,"trace_id":u() if app else None,"backend_event_id":u() if status==200 else None}
        if app:row["pep_event_ids"]=[u() for _ in range(2 if status==200 else 1)]
        rows.append(row)
    return rows
def payload(rows):
    events=[];findings=[]
    for r in rows:
        t=r["trace_id"]
        if not t:continue
        ids=r["pep_event_ids"]+([r["backend_event_id"]] if r["backend_event_id"] else [])
        events.extend(SimpleNamespace(origin="live",trace=t,event_id=x) for x in ids)
        findings.append({"origin":"live","trace_id":t,"code":{200:"authorized_execution",403:"authorization_denied"}.get(r["status"],"request_rejected"),"evidence_ids":ids})
    return {"findings":findings},events

class ReportTests(unittest.TestCase):
    def test_required_check_sets_cover_ten(self):
        self.assertEqual({i for v in REQUIRED.values() for id in v for i in SPEC[id][1]},set(range(1,11)))
        self.assertEqual([len(REQUIRED[p]) for p in ("preflight","isolation","final")],[12,13,13])
    def test_pass_only_complete(self):
        self.assertEqual(overall("final",checks("final")),"PASS")
        self.assertEqual(overall("final",checks("final")[:-1]),"INCONCLUSIVE")
    def test_duplicates_never_pass(self):
        cs=checks("offline");self.assertEqual(overall("offline",cs+[cs[0]]),"INCONCLUSIVE")
    def test_planned_counts_mandatory(self):
        cs=checks("final");cs[6]=check("final","G12-07",planned=0)
        self.assertEqual(overall("final",cs),"INCONCLUSIVE")
    def test_missing_observations_never_pass(self):
        cs=checks("isolation");cs[9]=check("isolation","G12-10",obs=19)
        self.assertEqual(overall("isolation",cs),"INCONCLUSIVE")
    def test_failure_blocks(self):
        cs=checks("final");cs[-1]=check("final","G12-14","FAIL",obs=0)
        self.assertEqual(overall("final",cs),"FAIL")
    def test_report_fills_missing_and_preserves_planned(self):
        with tempfile.TemporaryDirectory() as d:
            path,status,h=write_report(Path(d),"lab-1","isolation",[check("isolation","G12-01","FAIL")],{},[],None)
            self.assertEqual(status,"FAIL")
            m,r,_=verify_run(Path(d),path.name,h,require_pass=False)
            self.assertFalse(r["project_ready_for_human_review"])
            self.assertEqual(next(x for x in r["checks"] if x["check_id"]=="G12-10")["samples_planned"],20)
            with self.assertRaises(ValueError):verify_run(Path(d),path.name,h)
    def test_offline_pass_is_not_project_go(self):
        with tempfile.TemporaryDirectory() as d:
            path,status,h=write_report(Path(d),"offline","offline",checks("offline"),{},[],None)
            m,r,_=verify_run(Path(d),path.name,h)
            self.assertEqual(status,"PASS");self.assertFalse(r["project_ready_for_human_review"])
    def test_tamper_and_wrong_reference(self):
        with tempfile.TemporaryDirectory() as d:
            path,status,h=write_report(Path(d),"lab-1","final",checks("final"),{},[],None)
            self.assertEqual(status,"PASS")
            with self.assertRaises(ValueError):verify_run(Path(d),path.name,"a"*64)
            (path/"gate-report.md").write_text("fake")
            with self.assertRaises(ValueError):verify_run(Path(d),path.name,h)
    def test_reject_extra_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            path,status,h=write_report(Path(d),"lab-1","final",checks("final"),{},[],None)
            (path/"unreviewed.txt").write_text("extra")
            with self.assertRaises(ValueError):verify_run(Path(d),path.name,h)
    def test_runner_exception_safe(self):
        cs=[]
        def broken():raise ValueError("private test string")
        self.assertFalse(run_check(cs,"G12-01",broken))
        self.assertNotIn("private test string",cs[0].detail)
        self.assertEqual(cs[0].status,"INCONCLUSIVE")

class CorrelationTests(unittest.TestCase):
    def test_exact_edge_cases(self):
        cases=c.v9.edge.cases(False);rows=edge_fixture(cases)
        self.assertEqual(len(rows),58)
        self.assertEqual(sum(r["status"]==200 for r in rows),18)
        self.assertEqual(sum(bool(r["trace_id"]) for r in rows),45)
        self.assertTrue(expected_edge(cases,rows))
        rows[0]["status"]=403;self.assertFalse(expected_edge(cases,rows))
    def test_gateway_rejection_cannot_claim_trace(self):
        cases=c.v9.edge.cases(False);rows=edge_fixture(cases)
        next(r for r in rows if r["status"]==401)["trace_id"]=u()
        self.assertFalse(expected_edge(cases,rows))
    def test_duplicate_trace(self):
        cases=c.v9.edge.cases(False);rows=edge_fixture(cases)
        rows[1]["trace_id"]=rows[0]["trace_id"]
        self.assertFalse(expected_edge(cases,rows))
    def test_complete_correlation(self):
        rows=edge_fixture(c.v9.edge.cases(False));p,events=payload(rows)
        self.assertTrue(verify_trace(p,events,rows))
        self.assertFalse(verify_trace(p,events[:-1],rows))
    def test_synthetic_cannot_support_live(self):
        rows=edge_fixture(c.v9.edge.cases(False));p,events=payload(rows)
        events[0].origin="synthetic"
        self.assertFalse(verify_trace(p,events,rows))
    def test_wrong_finding(self):
        rows=edge_fixture(c.v9.edge.cases(False));p,events=payload(rows)
        p["findings"][0]["code"]="policy_drift"
        self.assertFalse(verify_trace(p,events,rows))
    def test_preserve_every_old_record(self):
        def row(id,h):return {"observation":{"origin":"live","event_id":id},"sha256":h}
        old={"store_id":u(),"config_sha256":"a"*64,"events":[row("a","old")]}
        new={**old,"events":[row("a","old"),row("b","new")]}
        self.assertTrue(preserved(old,new));new["events"][0]["sha256"]="different"
        self.assertFalse(preserved(old,new))
        self.assertFalse(preserved(old,{**old,"store_id":u()}))
    def test_network_records_exact(self):
        targets={k:{"service_ip":"10.0.0.1","pods":[{"ip":"10.0.0.2"}]} for k in c.TARGETS}
        rows=[]
        for id,src,dst,mode,allow in c.cases10():
            ips=[] if mode=="edge" else c.v10.expected_addresses(targets[dst],mode)
            rows.append({"case_id":id,"source":src,"target":dst,"target_mode":mode,"expected":"allow" if allow else "block","observed":"connected" if allow else "timeout","attempts":[{"address":ip,"result":"connected" if allow else "timeout"} for ip in ips for _ in range(2)]})
        self.assertTrue(Live.network_records(rows,targets));rows[-1]["observed"]="connected"
        self.assertFalse(Live.network_records(rows,targets))
    def test_network_refusal_inconclusive(self):
        with self.assertRaises(c.g1.CheckError):c.v10.judge([{"address":"10.0.0.1","result":"refused"}]*2,["10.0.0.1"],False)

class ReviewTests(unittest.TestCase):
    def test_explicit_lab_and_approval(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"config.yaml"
            x={"gate11_run_id":"gate11-lab-01-abc","gate11_manifest_sha256":"a"*64,"gate11_acceptance_ref":"review","disposable_lab_review_ref":"review","approved_isolated_lab":True}
            p.write_text(json.dumps(x));self.assertEqual(config12(p,{"lab_id":"lab-01"},"lab-01"),x)
            with self.assertRaises(ValueError):config12(p,{"lab_id":"lab-01"},"wrong")
            p.write_text(json.dumps({**x,"approved_isolated_lab":False}))
            with self.assertRaises(ValueError):config12(p,{"lab_id":"lab-01"},"lab-01")
    def test_missing_opa_not_pass(self):
        self.assertEqual(opa_pin("not-installed-gate12","1.2.3")[0],"INCONCLUSIVE")
    def test_version_mismatch(self):
        with patch("checks.local.shutil.which",return_value="/fake/opa"),patch("checks.local.subprocess.run",return_value=SimpleNamespace(returncode=0,stdout="Version: 1.2.4")):
            self.assertEqual(opa_pin("opa","1.2.3")[0],"FAIL")
if __name__=="__main__":unittest.main()
