import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import socket
import io
from contextlib import redirect_stdout
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from subprocess import CompletedProcess

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"scripts"))
from gate01_common import Settings, detect_cloud, manifest_groups, render, NAMES, NET, OBS
from validate_gate01 import preflight, write_report, report_check, Unavailable, ok, live_checks
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"probe"))
import probe

cfg_data={
    "cloud":"gcp","provider":"vertex","model_family":"gemini","project":"demo-project",
    "cluster_location":"us-central1-a","cluster":"gke-lab","vertex_location":"us-central1",
    "model_id":"gemini-test","artifact_location":"us-central1","artifact_repository":"demo",
    "probe_image":"us-central1-docker.pkg.dev/demo-project/demo/probe@sha256:"+"a"*64,
    "dns":{"mode":"pod-selector","namespace":"kube-system","labels":{"k8s-app":"kube-dns"}},
    "google_api_cidr":"199.36.153.8/30","fallback_enabled":False}
cfg=Settings.model_validate(cfg_data)
node={"spec":{"providerID":"gce://demo-project/us-central1-a/node"},"metadata":{"labels":{"iam.gke.io/gke-metadata-server-enabled":"true"}},"status":{"conditions":[{"type":"Ready","status":"True"}]}}

class ConfigTests(unittest.TestCase):
    def test_config(self): self.assertEqual(cfg.context,"gke_demo-project_us-central1-a_gke-lab")
    def test_invalid_settings(self):
        for k,v in [("cloud","aws"),("provider","bedrock"),("fallback_enabled",True),("model_id","claude-test"),
                    ("probe_image","image:latest"),("google_api_cidr","0.0.0.0/0"),
                    ("dns",{"mode":"node-local-ip","cidr":"0.0.0.0/0"}),("project","REPLACE")]:
            with self.subTest(k=k), self.assertRaises(ValueError):
                Settings.model_validate({**cfg_data,k:v})
    def test_wrong_registry(self):
        with self.assertRaises(ValueError):
            Settings.model_validate({**cfg_data,"probe_image":cfg.probe_image.replace("demo-project","elsewhere")})
    def test_detect(self):
        self.assertEqual(detect_cloud([node]),"gcp")
        self.assertEqual(detect_cloud([{"spec":{"providerID":"aws:///us-east-1a/i-123"}}]),"aws")
        self.assertEqual(detect_cloud([]),"unknown")
        self.assertEqual(detect_cloud([node,{}]),"mixed")
        self.assertEqual(detect_cloud([{"spec":{"providerID":"other://x"}}]),"unknown")

class RenderTests(unittest.TestCase):
    def test_groups(self):
        groups=manifest_groups(cfg,True,False)
        self.assertEqual(len(groups),5)
        objects=[item for group in groups.values() for item in group]
        for obj in objects:
            self.assertIn(obj["metadata"]["namespace"],NAMES)
            self.assertNotIn("0.0.0.0/0",json.dumps(obj))
            if obj["kind"] in ("Job","Deployment"):
                spec=obj["spec"]["template"]["spec"]
                self.assertFalse(spec["automountServiceAccountToken"])
                self.assertEqual(spec["serviceAccountName"],NAMES[obj["metadata"]["namespace"]])
                self.assertEqual(spec["containers"][0]["image"],cfg.probe_image)
                self.assertTrue(spec["containers"][0]["securityContext"]["runAsNonRoot"])
                self.assertEqual(spec["nodeSelector"]["iam.gke.io/gke-metadata-server-enabled"],"true")
            if obj["kind"]=="Service":self.assertEqual(obj["spec"]["type"],"ClusterIP")
        self.assertIn("169.254.169.254/32",json.dumps(groups))
        self.assertNotIn("169.254.169.252/32",json.dumps(groups))
    def test_standard_calico(self):
        groups=manifest_groups(cfg,False,False)
        self.assertIn("169.254.169.252/32",json.dumps(groups))
    def test_autopilot_no_selector(self):
        groups=manifest_groups(cfg,True,True)
        self.assertNotIn("nodeSelector",json.dumps(groups))
    def test_negative_network_paths(self):
        groups=manifest_groups(cfg,True,False)
        policies={o["metadata"]["name"]:o["spec"] for o in groups["00-setup.json"] if o["kind"]=="NetworkPolicy"}
        eg=policies["p10-gate01-net-egress"]["podSelector"]["matchExpressions"][0]["values"]
        ing=policies["p10-gate01-net-ingress"]["ingress"][0]["from"][0]["podSelector"]["matchExpressions"][0]["values"]
        self.assertIn("net-allow",eg);self.assertIn("net-allow",ing)
        self.assertNotIn("net-egress-deny",eg);self.assertIn("net-egress-deny",ing)
        self.assertIn("net-ingress-deny",eg);self.assertNotIn("net-ingress-deny",ing)
    def test_render(self):
        with tempfile.TemporaryDirectory() as d:
            render(manifest_groups(cfg,True,False),d)
            self.assertEqual(len(list(Path(d).glob("*.json"))),5)
            self.assertEqual(json.loads((Path(d)/"00-setup.json").read_text())["kind"],"List")

class ValidationTests(unittest.TestCase):
    @patch("validate_gate01.shutil.which",return_value="/fake")
    @patch("validate_gate01.run")
    @patch("validate_gate01.cmd_json")
    def test_preflight(self, cmd, run, which):
        run.return_value=CompletedProcess([],0,cfg.context+"\n","")
        cmd.side_effect=[{"status":"RUNNING","endpoint":"10.1.2.3","networkConfig":{"datapathProvider":"ADVANCED_DATAPATH"},
                          "workloadIdentityConfig":{"workloadPool":"demo-project.svc.id.goog"}},
                         {"clusters":[{"cluster":{"server":"https://10.1.2.3"}}]},{"items":[]},
                         {"items":[node]},[{"config":{"name":"aiplatform.googleapis.com"}}],{"format":"DOCKER"},{"image_summary":{}}]
        checks=[];facts={}
        preflight(cfg,checks,facts)
        self.assertTrue(ok(checks),checks)
        self.assertTrue(facts["dataplane_v2"])
    @patch("validate_gate01.shutil.which",return_value="/fake")
    @patch("validate_gate01.run")
    @patch("validate_gate01.cmd_json")
    def test_wrong_context_stops(self, cmd, run, which):
        run.return_value=CompletedProcess([],0,"wrong-context\n","")
        checks=[];preflight(cfg,checks,{})
        self.assertFalse(ok(checks));cmd.assert_not_called()
    @patch("validate_gate01.shutil.which",return_value="/fake")
    @patch("validate_gate01.run")
    @patch("validate_gate01.cmd_json")
    def test_wrong_endpoint_stops(self, cmd, run, which):
        run.return_value=CompletedProcess([],0,cfg.context+"\n","")
        cmd.side_effect=[{"endpoint":"10.1.2.3"},{"clusters":[{"cluster":{"server":"https://10.9.9.9"}}]}]
        checks=[];preflight(cfg,checks,{})
        self.assertFalse(ok(checks));self.assertEqual(cmd.call_count,2)
    def test_inconclusive(self):
        def fail(): raise Unavailable("unavailable")
        checks=[];report_check(checks,"thing",fail)
        self.assertEqual(checks[0]["status"],"INCONCLUSIVE")
        self.assertFalse(ok(checks))
    def test_report(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"evidence.json"
            self.assertEqual(write_report(path,"preflight","abc",[{"check":"x","status":"PASS","detail":"safe"}],{}),0)
            self.assertEqual(json.loads(path.read_text())["status"],"PASS")
            self.assertTrue(path.with_suffix(".json.sha256").exists())
            self.assertEqual(write_report(path,"preflight","abc",[{"check":"x","status":"INCONCLUSIVE","detail":"safe"}],{}),1)
    @patch("validate_gate01.run")
    @patch("validate_gate01.kget")
    def test_live_reports(self, get, run):
        groups=manifest_groups(cfg,True,False)
        jobs=[copy.deepcopy(j) for gs in groups.values() for j in gs if j["kind"]=="Job"]
        times=[("2026-01-01T00:00:01Z","2026-01-01T00:00:02Z"),("2026-01-01T00:00:03Z","2026-01-01T00:00:04Z"),
               ("2026-01-01T00:00:03Z","2026-01-01T00:00:04Z"),("2026-01-01T00:00:05Z","2026-01-01T00:00:06Z"),
               ("2026-01-01T00:00:07Z","2026-01-01T00:00:08Z")]
        for job,(start,end) in zip(jobs,times):
            job["status"]={"succeeded":1,"startTime":start,"completionTime":end}
        dep=copy.deepcopy(next(i for i in groups["00-setup.json"] if i["kind"]=="Deployment"))
        dep["status"]={"readyReplicas":1}
        get.side_effect=[dep,*jobs]
        records=[{"probe":j["spec"]["template"]["spec"]["containers"][0]["args"][0],
                  "status":"PASS","detail":detail} for j,detail in zip(jobs,["Target reached","TCP timeout","TCP timeout","Target reached","Non-empty Gemini response"])]
        run.side_effect=[CompletedProcess([],0,json.dumps(record),"") for record in records]
        checks=[];live_checks(cfg,checks,groups)
        self.assertTrue(ok(checks),checks)
    @patch("validate_gate01.run")
    @patch("validate_gate01.kget")
    def test_live_not_complete(self,get,run):
        get.return_value={"status":{},"spec":{"template":{"spec":{"containers":[{"image":cfg.probe_image}],"serviceAccountName":"network-probe-sa"}}}}
        checks=[];live_checks(cfg,checks,manifest_groups(cfg,True,False))
        self.assertFalse(ok(checks))

class ProbeTests(unittest.TestCase):
    @patch.dict("os.environ",{"TARGET_HOST":"internal.example","TARGET_PORT":"8080"})
    @patch("probe.socket.getaddrinfo",side_effect=socket.gaierror())
    def test_dns_error_never_satisfies_deny(self, dns):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(probe.network("net-egress-deny"),1)
    @patch.dict("os.environ",{"TARGET_HOST":"internal.example","TARGET_PORT":"8080"})
    @patch("probe.socket.getaddrinfo",return_value=[])
    @patch("urllib.request.build_opener")
    def test_timeout_deny_only(self, opener, dns):
        opener.return_value.open.side_effect=TimeoutError()
        with redirect_stdout(io.StringIO()):
            self.assertEqual(probe.network("net-egress-deny"),0)
            self.assertEqual(probe.network("net-ingress-deny"),0)
            self.assertEqual(probe.network("net-allow"),1)
    @patch.dict("os.environ",{"TARGET_HOST":"internal.example","TARGET_PORT":"8080"})
    @patch("probe.socket.getaddrinfo",return_value=[])
    @patch("urllib.request.build_opener")
    def test_reachable_negative_fails(self, opener, dns):
        response=opener.return_value.open.return_value.__enter__.return_value
        response.status=200;response.read.return_value=b"project10-ok"
        with redirect_stdout(io.StringIO()):
            self.assertEqual(probe.network("net-egress-deny"),1)
            self.assertEqual(probe.network("net-allow"),0)
    @patch.dict("os.environ",{"TARGET_HOST":"internal.example","TARGET_PORT":"8080"})
    @patch("probe.socket.getaddrinfo",return_value=[])
    @patch("urllib.request.build_opener")
    def test_connection_refused_is_not_timeout_proof(self, opener, dns):
        opener.return_value.open.side_effect=ConnectionRefusedError()
        with redirect_stdout(io.StringIO()):
            self.assertEqual(probe.network("net-ingress-deny"),1)

if __name__=="__main__":
    unittest.main()
