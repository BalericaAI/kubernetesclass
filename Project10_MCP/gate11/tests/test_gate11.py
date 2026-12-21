"""Actual CrewAI and LangGraph, mock inference, no network or cloud credentials."""
import sys,os,json,sqlite3,copy,unittest,uuid,hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch,Mock
HERE=Path(__file__).resolve().parents[1];sys.path[:0]=[str(HERE/"src"),str(HERE/"scripts"),str(HERE.parent/"gate01/scripts")]
from p10_intel.contracts import *
from p10_intel.evidence import *
from p10_intel.catalog import *
from p10_intel.providers import *
from p10_intel.ledger import Ledger
from p10_intel.workflow import *
from p10_intel.deployment import *
from p10_intel.presentation import outputs
from validate_gate11 import extract_report,safe_spec
from gate01_common import Settings,dns_rule

def fixture_spec():return RunSpec(run_id="123456789abc",evidence=synthetic(),provider=ProviderConfig(provider="mock",cloud="local",model_id="fixture"))
def g1_config():
    return Settings(cloud="gcp",provider="vertex",model_family="gemini",project="fixture-project",cluster_location="us-central1-a",cluster="fixture-gke",vertex_location="us-central1",model_id="gemini-approved",artifact_location="us-central1",artifact_repository="lab",probe_image="us-central1-docker.pkg.dev/fixture-project/lab/probe@sha256:"+"a"*64,dns={"mode":"pod-selector","namespace":"kube-system","labels":{"k8s-app":"kube-dns"}},google_api_cidr="199.36.153.8/30",fallback_enabled=False)
def write_report(path,data):
    path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(data));h=sha(path);path.with_suffix(".json.sha256").write_text(h+"  "+path.name+"\n");return h
def source_fixture(root):
    prev=None;regs=json.loads((HERE.parent/"gate10/config/threats.json").read_text())
    for i in range(1,11):
        gate=f"{i:02}";b=root/f"gate{gate}";c=b/"config"/f"gate{gate}.local.json";c.parent.mkdir(parents=True)
        c.write_text(g1_config().model_dump_json() if i==1 else '{"run_id":"0123456789"}')
        d={"project":"Project10","gate":gate,"phase":"live","status":"PASS","config_sha256":sha(c),"checks":[{"check":"test","status":"PASS"}],"facts":{}}
        if i>1:d[f"gate{i-1:02}_evidence_sha256"]=prev
        if i==9:d["facts"]={"policy_revision":"a"*64,"dataplane_v2":True,"autopilot":False}
        if i==10:
            r=b/"config/threats.json";r.write_text(json.dumps(regs));d["threat_register_sha256"]=sha(r);d["checks"].append({"check":"live-correlation","status":"PASS"})
            d["fixture_cases"]=[{"id":f"F{n:02}","status":"PASS","expected_reason":reason,"observed_reason":reason,"backend_calls":int(n in (1,29)),"events":["policy_dispatch","policy_receipt","tool_dispatch","backend_operation"] if n in (1,29) else ["policy_decision"],"UNTRUSTED":"do not transfer this"} for n,reason in enumerate(EXPECTED_REASONS,1)]
            d["facts"]={"gate09_evidence_sha256":prev,"policy_revision":"a"*64,"fresh_live_controls":["LIVE-TLS-SDK","LIVE-OAUTH","LIVE-CNI","LIVE-EXPOSURE","LIVE-RECEIPTS"],"results":[{"actor":actor,"gateway_request_ids":[uuid.uuid4().hex for _ in range(6)],"decision_ids":[str(uuid.uuid4()) for _ in range(4)],"receipt_ids":[str(uuid.uuid4()) for _ in range(2)],"tcp_observations":16} for actor in ("falcon","lindworm")]}
        prev=write_report(b/"evidence/live.json",d)
    return prev

class TestGate11(unittest.TestCase):
    def test_real_frameworks_scoped_review_resume(self):
        with TemporaryDirectory() as td:
            s=fixture_spec();p=MockProvider()
            r=execute(s,Path(td),p)
            self.assertEqual(p.calls,list(ROLES));self.assertEqual(r.status,"AWAITING_REVIEW");self.assertEqual(r.severity,"CRITICAL")
            self.assertFalse(r.execution_authorized)
            p2=MockProvider();r2=execute(s,Path(td),p2,"acknowledge")
            self.assertEqual(r2,r.model_copy(update={"status":"ACKNOWLEDGED"}));self.assertEqual(p2.calls,[])
            with self.assertRaises(ValueError):execute(s,Path(td),p2,"start")
            with self.assertRaises(ValueError):execute(s,Path(td),p2,"acknowledge")
    def test_reject_review(self):
        with TemporaryDirectory() as td:
            s=fixture_spec();p=MockProvider();execute(s,Path(td),p)
            r=execute(s,Path(td),p,"reject")
            self.assertEqual(r.status,"REJECTED");self.assertFalse(r.execution_authorized);self.assertEqual(len(p.calls),5)
    def test_provider_unavailable_and_invalid_outputs(self):
        for mode,expected in (("offline","provider_unavailable"),("bad","invalid_output")):
            with TemporaryDirectory() as td:
                s=fixture_spec();p=MockProvider(mode)
                r=execute(s,Path(td),p);self.assertEqual(r.status,"DEGRADED");self.assertEqual(len(p.calls),5)
                self.assertTrue(all(x.status==expected for x in r.assessments));self.assertFalse(r.execution_authorized)
                self.assertEqual(r.severity,"CRITICAL");self.assertEqual(r.source_verdict,"TEST_ONLY")
                with self.assertRaises(ValueError):execute(s,Path(td),p,"acknowledge")
    def test_ambiguous_slot_no_retry_and_binding(self):
        with TemporaryDirectory() as td:
            s=fixture_spec();p=MockProvider();l=Ledger(Path(td)/"calls.sqlite",s)
            with l.conn() as c:c.execute("INSERT INTO calls VALUES (?,?,NULL)",(s.run_id,"certificate"))
            self.assertEqual(l.complete("certificate",p,[]).status,"interrupted")
            self.assertEqual(p.calls,[]);self.assertEqual(l.count(),1)
            r=execute(s,Path(td),p)
            self.assertEqual(r.status,"DEGRADED");self.assertEqual(len(p.calls),4);self.assertEqual(r.provider_attempts,5)
            bad=s.model_dump();bad["evidence"]["facts"][0]["count"]=99
            with self.assertRaises(ValueError):Ledger(Path(td)/"calls.sqlite",RunSpec.model_validate(bad))
    def test_actual_langgraph_interrupted_node_recovery(self):
        # Force an interruption after the triage checkpoint, then rebuild graph in a fresh invocation.
        with TemporaryDirectory() as td:
            s=fixture_spec();p=MockProvider()
            original=__import__("p10_intel.workflow",fromlist=["crew_stage"]).crew_stage
            def crash(roles,*args):
                if roles==("risk",):raise RuntimeError("simulated process crash")
                return original(roles,*args)
            with patch("p10_intel.workflow.crew_stage",side_effect=crash):
                with self.assertRaises(RuntimeError):execute(s,Path(td),p)
            self.assertEqual(p.calls,list(ROLES[:3]))
            p2=MockProvider();r=execute(s,Path(td),p2,"resume")
            self.assertEqual(p2.calls,["risk","remediation"]);self.assertEqual(r.provider_attempts,5);self.assertEqual(r.status,"AWAITING_REVIEW")
    def test_scope_and_strict_model_output(self):
        s=fixture_spec()
        valid=options("certificate",s.evidence)
        code,item=next(iter(valid.items()))
        self.assertEqual(validate_selection("certificate",s.evidence,json.dumps({"choices":[{"code":code,"evidence_ids":item["evidence_ids"]}]})).choices[0].code,code)
        for bad in ({"choices":[{"code":code,"evidence_ids":["E99"]}]},{"choices":[{"code":"propose_incident_triage","evidence_ids":["E14","E12"]}]},{"choices":[{"code":code,"evidence_ids":item["evidence_ids"]}],"execute":True}):
            with self.assertRaises(ValueError):validate_selection("certificate",s.evidence,json.dumps(bad))
        with self.assertRaises(ValueError):RunSpec(run_id=s.run_id,evidence=s.evidence,provider=config_for(g1_config()))
        with self.assertRaises(ValueError):ProviderConfig(provider="bedrock",cloud="gcp",model_id="anthropic.claude-test",location="us-east-1")
        with self.assertRaises(ValueError):ProviderConfig(provider="vertex",cloud="gcp",model_id="gemini-test",project="fixture-project",location="us-east1",api_cidr="199.36.153.8/30",fallback_enabled=True)
    def test_lineage_projection_and_tampering(self):
        with TemporaryDirectory() as td:
            root=Path(td);h=source_fixture(root)
            g1,r,e=lineage(root)
            self.assertEqual(e.source_sha256,h);self.assertEqual(len(e.facts),13)
            self.assertNotIn("UNTRUSTED",e.model_dump_json());self.assertNotIn("receipt_ids",e.model_dump_json())
            # Local mock may analyze live-format synthetic lineage; never need actual cloud.
            p10=root/"gate10/evidence/live.json";d=json.loads(p10.read_text())
            d["fixture_cases"][1]["backend_calls"]=1;write_report(p10,d)
            with self.assertRaises(ValueError):lineage(root)
            d["fixture_cases"][1]["backend_calls"]=0;write_report(p10,d)
            p10.write_text(p10.read_text()+" ")
            with self.assertRaises(ValueError):lineage(root)
    def test_live_shaped_evidence_with_mock_only(self):
        with TemporaryDirectory() as td:
            root=Path(td);source_fixture(root);g1,r,e=lineage(root)
            s=RunSpec(run_id="abcdef123456",evidence=e,provider=ProviderConfig(provider="mock",cloud="local",model_id="fixture"))
            p=MockProvider();report=execute(s,root/"mock-state",p)
            self.assertEqual(report.status,"AWAITING_REVIEW")
            self.assertEqual(report.severity,"REVIEW");self.assertEqual(report.provider,"mock")
            self.assertEqual(len(p.calls),5)
            self.assertFalse(report.execution_authorized)
    def test_manifests_and_policy_drift(self):
        with TemporaryDirectory() as td:
            root=Path(td);source_fixture(root);g1,r,e=lineage(root)
            s=RunSpec(run_id="123456789abc",evidence=e,provider=config_for(g1));grp=make_manifest(g1,s,g1.probe_image,"standard-rwo",False)
            self.assertEqual(set(grp),{"00-input.json","01-start.json","02-acknowledge.json","03-reject.json","04-resume.json"})
            for k in ("01-start.json","02-acknowledge.json","03-reject.json","04-resume.json"):
                p=grp[k][0]["spec"]["template"]["spec"];self.assertEqual(p["serviceAccountName"],SA)
                self.assertFalse(p["automountServiceAccountToken"]);self.assertEqual(len(p["containers"]),1)
                self.assertFalse(any("secret" in v for v in p["volumes"]));self.assertTrue(p["containers"][0]["securityContext"]["readOnlyRootFilesystem"])
                safe_spec(p,p);bad=copy.deepcopy(p);bad["containers"][0]["securityContext"]["privileged"]=True
                with self.assertRaises(ValueError):safe_spec(p,bad)
            labels={**LABELS,"p10-g11-run":s.run_id}
            def net(n,spec):return {"metadata":{"name":n},"spec":spec}
            policies=[net("default-deny",{"podSelector":{},"policyTypes":["Ingress","Egress"]}),
              net("gate09-vertex-egress",{"podSelector":{"matchLabels":{"project":"project10","p10-gate09-role":"vertex"}},"policyTypes":["Egress"],"egress":[dns_rule(g1),{"to":[{"ipBlock":{"cidr":"169.254.169.254/32"}}],"ports":[{"protocol":"TCP","port":80},{"protocol":"TCP","port":8080}]},{"to":[{"ipBlock":{"cidr":g1.google_api_cidr}}],"ports":[{"protocol":"TCP","port":443}]}]})]
            verify_policy(g1,policies,True,labels)
            with self.assertRaises(ValueError):verify_policy(g1,policies+[net("wildcard",{"podSelector":{},"policyTypes":["Egress"],"egress":[{}]})],True,labels)
    def test_report_validation_and_dashboard(self):
        with TemporaryDirectory() as td:
            s=fixture_spec();p=MockProvider();r=execute(s,Path(td)/"state",p)
            logs=json.dumps({"event":"gate11_result","report":r.model_dump(mode="json")})
            self.assertEqual(extract_report(logs,s),r)
            with self.assertRaises(ValueError):extract_report(logs+"\n"+logs,s)
            bad=r.model_dump();bad["severity"]="REVIEW"
            with self.assertRaises(ValueError):validate_report(bad,s)
            bad=r.model_dump();bad["execution_authorized"]=True
            with self.assertRaises(ValueError):validate_report(bad,s)
            outputs(Path(td)/"out",r,s);self.assertIn("TEST_ONLY",(Path(td)/"out/dashboard.html").read_text())
            self.assertIn("execution_authorized 0",(Path(td)/"out/metrics.prom").read_text())
    def test_vertex_adapter_contract_without_cloud(self):
        from google.auth.compute_engine import Credentials
        from google import genai
        import google.auth
        cfg=config_for(g1_config());client=Mock();client.models.generate_content.return_value=Mock(text="{}")
        with patch.dict(os.environ,{},clear=True),patch("socket.getaddrinfo",return_value=[(None,None,None,None,("199.36.153.8",443))]),patch.object(google.auth,"default",return_value=(Credentials(),cfg.project)),patch.object(genai,"Client",return_value=client) as create:
            self.assertEqual(VertexProvider(cfg).complete("test"),"{}")
            self.assertTrue(create.call_args.kwargs["vertexai"])
            self.assertEqual(create.call_args.kwargs["http_options"].retry_options.attempts,1)
            self.assertEqual(client.models.generate_content.call_args.kwargs["model"],cfg.model_id)
        with patch.dict(os.environ,{},clear=True),patch("socket.getaddrinfo",return_value=[(None,None,None,None,("8.8.8.8",443))]):
            with self.assertRaises(ProviderUnavailable):VertexProvider(cfg).complete("test")
    def test_bedrock_adapter_contract_without_cloud(self):
        import boto3
        cfg=ProviderConfig(provider="bedrock",cloud="aws",model_id="anthropic.claude-example",location="us-east-1")
        sess=Mock();sess.get_credentials.return_value=Mock(method="assume-role-with-web-identity")
        sess.client.return_value.converse.return_value={"output":{"message":{"content":[{"text":"{}"}]}}}
        with patch.dict(os.environ,{},clear=True),patch.object(boto3,"Session",return_value=sess):
            self.assertEqual(BedrockProvider(cfg).complete("test"),"{}")
            self.assertEqual(sess.client.return_value.converse.call_args.kwargs["modelId"],cfg.model_id)
            self.assertEqual(sess.client.call_args.kwargs["config"].retries["total_max_attempts"],1)
            sess.get_credentials.return_value=Mock(method="env")
            with self.assertRaises(ProviderUnavailable):BedrockProvider(cfg).complete("test")
if __name__=="__main__":unittest.main()
