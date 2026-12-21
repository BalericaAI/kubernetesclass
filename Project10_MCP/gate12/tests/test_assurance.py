"""Local-only tests: fabricated reports are kept in temporary directories."""
import sys,unittest,tempfile,copy,json,importlib.util,io,contextlib
from types import SimpleNamespace
from pathlib import Path
from datetime import timedelta
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from p10_assurance.core import *
from p10_assurance.live import *
from p10_assurance.reporting import *
def fixtures():
    return [{"id":f"F{i:02}","status":"PASS","expected_reason":"expected","observed_reason":"expected","backend_calls":int(i in (1,29)),"request_id":"random"} for i in range(1,30)]
def reports(g,ts):
    d={"project":"Project10","gate":g,"phase":"live","status":"PASS","timestamp":ts,
       "checks":[{"check":m,"status":"PASS"} for m in MARKERS[g]],"facts":{}}
    if g=="08":d["facts"]={"distinct_public_keys":9,"consecutive_spki_changes_per_identity":3,"generations":[{"spki_sha256":str(i)} for i in range(9)],"denials":[{"reason":x} for x in ("certificate_revoked","revocation_status_unavailable")],"allowed_receipts":[{}]*12,"policy_calls":21}
    if g=="09":
        d["checks"] += [{"check":"matrix-"+k,"status":"PASS"} for k in MATRIX]
        d["facts"]={"network_matrix":{k:{} for k in MATRIX},"rbac":{"counts":{"PASS":20,"FAIL":0,"INCONCLUSIVE":0},"exceptions":[]}}
    if g=="10":
        d["fixture_cases"]=fixtures()
        d["facts"]={"results":[{"actor":a,"gateway_request_ids":[a+str(i) for i in range(6)],"decision_ids":[a+str(i) for i in range(4)],"receipt_ids":[a+str(i) for i in range(2)],"tcp_observations":16} for a in ("falcon","lindworm")],
           "fresh_live_controls":["LIVE-TLS-SDK","LIVE-OAUTH","LIVE-CNI","LIVE-EXPOSURE","LIVE-RECEIPTS"]}
    return d
def chain(root,n=11):
    prior=None;ts=now()-timedelta(minutes=2)
    for i in range(1,n+1):
        g=f"{i:02}";c,p=paths(root,i);c.parent.mkdir(parents=True)
        c.write_text("{}");d=reports(g,ts.isoformat());d["config_sha256"]=sha(c)
        if prior:d[f"gate{i-1:02}_evidence_sha256"]=prior
        if i==11:
            d["facts"]={"gate10_evidence_sha256":prior,"provider":"vertex","review":"acknowledged","execution_authorized":False,"provider_attempts":5}
            d["analysis"]={"evidence_sha256":prior,"provider":"vertex","source":"gate10_live_assessment","source_verdict":"PASS","status":"ACKNOWLEDGED","execution_authorized":False,"provider_attempts":5,"assessments":[{"role":r,"status":"ok"} for r in sorted(ROLES)]}
        prior=write(p,d)
def mutate(p,fn):
    d=read(p);fn(d);p.unlink();side(p).unlink();write(p,d)
class Assurance(unittest.TestCase):
    def test_hash_and_append_only(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"record.json";write(p,{"a":1})
            self.assertEqual(verified(p)[1],{"a":1})
            with self.assertRaises(Failed):write(p,{"a":2})
            p.write_text('{"a":2}')
            with self.assertRaises(Failed):verified(p)
    def test_missing_hash_inconclusive(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"record.json";p.write_text("{}")
            with self.assertRaises(Unknown):verified(p)
    def test_duplicate_json_and_nonfinite(self):
        for s in ('{"a":1,"a":2}','{"a":NaN}'):
            with self.assertRaises(Failed):parse(s)
    def test_complete_synthetic_lineage(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);chain(root);self.assertEqual(len(lineage(root,11)),11)
    def test_rehash_does_not_bypass_link(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);chain(root)
            mutate(paths(root,4)[1],lambda d:d.update(extra=True))
            with self.assertRaises(Failed):lineage(root,11)
    def test_mock_not_live(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);chain(root)
            mutate(paths(root,11)[1],lambda d:d.update(phase="mock"))
            with self.assertRaises(Failed):lineage(root,11)
    def test_config_drift(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);chain(root)
            paths(root,1)[0].write_text('{"modified":true}')
            with self.assertRaises(Failed):lineage(root,11)
    def test_missing_marker(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);chain(root,9)
            mutate(paths(root,9)[1],lambda d:d["checks"].pop())
            with self.assertRaises(Failed):lineage(root,9)
    def test_denied_dispatch(self):
        d=reports("10",now().isoformat());d["fixture_cases"][1]["backend_calls"]=1
        with self.assertRaises(Failed):gateway_report(d)
    def test_duplicate_receipt(self):
        d=reports("10",now().isoformat());d["facts"]["results"][1]["receipt_ids"]=d["facts"]["results"][0]["receipt_ids"]
        with self.assertRaises(Failed):gateway_report(d)
    def test_inference_cannot_authorize(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);chain(root)
            mutate(paths(root,11)[1],lambda d:d["analysis"].update(execution_authorized=True))
            with self.assertRaises(Failed):lineage(root,11)
    def test_replay_allows_fresh_fixture_ids_but_not_outcomes(self):
        a=reports("10",now().isoformat());a["config_sha256"]="a";b=copy.deepcopy(a)
        b["fixture_cases"][0]["request_id"]="new"
        equivalent(a,b,"10")
        b["fixture_cases"][1]["backend_calls"]=1
        with self.assertRaises(Failed):equivalent(a,b,"10")
    def test_replayed_old_job_rejected(self):
        ts=now();s={"started_at":(ts-timedelta(minutes=2)).isoformat()};j={"uid":"xyz","start":(ts-timedelta(minutes=3)).isoformat(),"end":ts.isoformat()}
        with self.assertRaises(Failed):verify_window(s,[j],ts.isoformat(),ts.isoformat())
        j["start"]=(ts-timedelta(minutes=1)).isoformat();verify_window(s,[j],ts.isoformat(),ts.isoformat())
    def test_stage_order_and_duplicate_job(self):
        ts=now();s={"started_at":(ts-timedelta(minutes=10)).isoformat()};j={"uid":"xyz","start":(ts-timedelta(minutes=5)).isoformat(),"end":ts.isoformat()}
        with self.assertRaises(Failed):verify_window(s,[j],ts.isoformat(),ts.isoformat(),(ts-timedelta(minutes=1)).isoformat())
        with self.assertRaises(Failed):verify_window(s,[j,j],ts.isoformat(),ts.isoformat())
    def test_result_priority(self):
        self.assertEqual(result([]),"INCONCLUSIVE")
        self.assertEqual(result([{"status":"PASS"},{"status":"INCONCLUSIVE"}]),"INCONCLUSIVE")
        self.assertEqual(result([{"status":"FAIL"},{"status":"INCONCLUSIVE"}]),"FAIL")
        self.assertEqual(result([{"status":"PASS"}]),"PASS")
    def test_check_classification(self):
        rows=[]
        check(rows,"a","mock",lambda:require(False,"bad"))
        check(rows,"b","mock",lambda:(_ for _ in ()).throw(Unknown("missing")))
        self.assertEqual([r["status"] for r in rows],["FAIL","INCONCLUSIVE"])
    def test_snapshot_drift_hash(self):
        state={"port":443,"public":False,"ready":True}
        def fake(ctx,*args):
            if args[:2]==("get","namespace"):
                ns=args[2]
                return {"metadata":{"uid":ns,"labels":{"project":"project10","pod-security.kubernetes.io/enforce":"restricted"}}}
            ns=args[1];kind=args[3];active=ns in NAMES[:7]
            if kind=="deployments.apps" and active:
                return {"items":[{"metadata":{"name":"server","uid":ns+"d","generation":1},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"server"}}},"status":{"readyReplicas":int(state["ready"]),"updatedReplicas":1,"observedGeneration":1}}]}
            if kind=="pods" and active:
                return {"items":[{"metadata":{"uid":ns+"p","labels":{"app":"server"}},"spec":{"volumes":[]},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"name":"app","ready":True,"imageID":"digest","restartCount":0}]}}]}
            if kind=="services" and active:
                return {"items":[{"metadata":{"uid":ns+"s","name":"service"},"spec":{"type":"LoadBalancer" if state["public"] else "ClusterIP","ports":[{"port":state["port"]}]}}]}
            return {"items":[]}
        with patch("p10_assurance.live.k",side_effect=fake):
            first=snapshot("ctx")
            self.assertEqual(snapshot("ctx"),first)
            state["port"]=8443;self.assertNotEqual(snapshot("ctx"),first)
            state["public"]=True
            with self.assertRaises(Failed):snapshot("ctx")
            state["public"]=False;state["ready"]=False
            with self.assertRaises(Failed):snapshot("ctx")
    def test_stage_receipt_scope_and_hash(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);chain(root,10);c=lineage(root,10);t=now()
            s={"id":"id","started_at":(t-timedelta(minutes=5)).isoformat(),"code_sha256":"c","cluster_uid":"u"}
            j={"uid":"1","start":(t-timedelta(minutes=4)).isoformat(),"end":(t-timedelta(minutes=3)).isoformat()}
            r={"phase":"live","status":"PASS","gate":"10","session_id":"id","source_binding":binding(c),"code_sha256":"c","replay_sha256":"h","cluster_uid":"u","prior_stage_sha256":None,"snapshot_sha256":"a"*64,"exit_code":0,"jobs":[j],"captured_at":t.isoformat(),"checks":[{"id":"independent-live-replay","scope":"fresh_live","status":"PASS","detail":"Independent validator PASS; fresh owned jobs, identical facts, stable operational snapshot"}]}
            stage_link(r,"10",s,c,"h",None)
            for field,val in (("phase","mock"),("replay_sha256","tampered"),("cluster_uid","other"),("prior_stage_sha256","bad")):
                bad={**r,field:val}
                with self.assertRaises(Failed):stage_link(bad,"10",s,c,"h",None)
    def test_staged_cli_with_mocked_cluster_and_replay(self):
        # Exercise actual capture/final orchestration, never claim this fixture is live.
        spec=importlib.util.spec_from_file_location("gate12_cli",Path(__file__).resolve().parents[1]/"scripts/validate_gate12.py")
        cli=importlib.util.module_from_spec(spec);spec.loader.exec_module(cli)
        t=now();at=lambda seconds:(t-timedelta(seconds=seconds)).isoformat()
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);chain(root);sp=root/"session";sp.mkdir()
            mutate(paths(root,11)[1],lambda d:d.update(timestamp=at(45)))
            session={"id":"test-only","started_at":at(600),"context":"ctx","cluster_uid":"uid","code_sha256":"c"}
            def names(root,gate,action):return ["a-"+gate,"b-"+gate]
            def fake_jobs(ctx,nms):
                g=nms[0][-2:];start,end=(240,130) if g=="10" else (80,50)
                return [{"name":n,"uid":n,"start":at(start),"end":at(end)} for n in nms]
            def fake_validator(root,gate,phase,interpreter,p,extra):
                d=read(paths(root,int(gate))[1]);d["timestamp"]=at(91 if gate=="10" else 31)
                return write(p,d),d
            args=SimpleNamespace(command="capture-gateway",python="fixture",assessment_job="start",session=str(sp),report=str(sp/"final.json"),mock_report="mock")
            with contextlib.redirect_stdout(io.StringIO()),patch.object(cli,"get_session",return_value=(sp,session)),patch.object(cli,"stage_names",side_effect=names),patch.object(cli,"jobs",side_effect=fake_jobs),patch.object(cli,"snapshot",return_value="a"*64),patch.object(cli,"identity",return_value="uid"),patch.object(cli,"run_validator",side_effect=fake_validator),patch.object(cli,"gateway_args",return_value=[]),patch.object(cli,"intelligence_args",return_value=[]),patch.object(cli,"mock_proof",return_value="b"*64):
                with patch.object(cli,"now",return_value=t-timedelta(seconds=90)):
                    self.assertEqual(cli.capture(args,root),0)
                args.command="capture-intelligence"
                with patch.object(cli,"now",return_value=t-timedelta(seconds=30)):
                    self.assertEqual(cli.capture(args,root),0)
                with patch.object(cli,"now",return_value=t):
                    self.assertEqual(cli.final(args,root),0)
                    self.assertEqual(read(sp/"final.json")["human_signoff"],"PENDING")
                with patch.object(cli,"snapshot",return_value="x"*64):
                    args.report=str(sp/"drift.json")
                    self.assertEqual(cli.final(args,root),2)
                    self.assertEqual(read(sp/"drift.json")["status"],"FAIL")
    def test_report_exports_counts_and_safe_html(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"mock.json";d=payload("mock",[{"id":"x","scope":"mock","status":"FAIL","detail":"<script>"}],"a")
            write(p,d);presentation(p,d)
            self.assertIn("&lt;script&gt;",p.with_suffix(".html").read_text())
            self.assertIn('failures="1"',p.with_suffix(".xml").read_text())
            self.assertEqual(d["aws"],"NOT_TESTED");self.assertEqual(d["human_signoff"],"PENDING")
if __name__=="__main__":unittest.main()
