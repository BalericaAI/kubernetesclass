"""Local synthetic tests. No Kubernetes/GCP writes or calls."""
from __future__ import annotations
import copy
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch
from uuid import uuid4

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate04-opa-runtime"))
import gate04_common as c
from opa_credentials import create_token,read_token
from decision_contract import Decision,interpret
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec); sys.modules[name]=mod
    spec.loader.exec_module(mod)
    return mod
v=module("gate04_validator_test",ROOT/"gates/gate04-opa-runtime/validate.py")
sys.path.pop(0)
import release_policy as release
g1fixture=module("gate04_g1_fixture",ROOT/"tests/unit/test_gate01_validator.py")
from common import FILES
from gate03_common import G3_FILES

def fixture(root,run,meta,ids,files):
    d=root/run; d.mkdir()
    (d/"run-metadata.json").write_text(json.dumps(dict(meta,run_id=run)))
    (d/"gate-results.json").write_text(json.dumps({"status":"PASS","checks":[{"check_id":x,"mandatory":True,"status":"PASS"} for x in sorted(ids)]}))
    for n in files-{"run-metadata.json","gate-results.json"}: (d/n).write_text("synthetic fixture")
    (d/"sha256-manifest.txt").write_text("".join(f"{c.sha((d/n).read_bytes())}  {n}\n" for n in sorted(files)))
    return d

def records(mode,run,revision):
    return [{"run_id":run,"case_id":name,"http_status":status,"observed":kind,
            "revision":revision if kind=="revision" else None}
            for name,_,_,_,_,status,kind in v.check_api.cases(mode)]

class TestGate04(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.base=Path(self.tmp.name)
        self.lab=c.g1.validate_config(g1fixture.config())
        self.p2={"gate01_run_id":"gate01-lab-07-FIXTURE","gate01_acceptance_ref":"fixture",
          "kingdoms_image":"example.invalid/kingdoms@sha256:"+"a"*64,"python_base_image":"example.invalid/python@sha256:"+"b"*64,
          "image_review_ref":"fixture","maximum_probe_age_minutes":60}
        self.p3={"gate02_run_id":"gate02-lab-07-FIXTURE","gate02_acceptance_ref":"fixture","kong_review_ref":"fixture",
                 "ingress_class":"kong","hostname":"test.lab.example","ca_file":"unused","ca_sha256":"c"*64,"local_https_port":18443}
        self.ca=self.base/"ca.pem"
        ca=ssl.get_default_verify_paths().cafile
        if not ca:
            self.skipTest("No installed CA PEM for local fixture")
        pem=Path(ca).read_text(encoding="utf-8")
        # Only a single installed public certificate is needed to test CA parsing.
        begin=pem.index("-----BEGIN CERTIFICATE-----")
        end=pem.index("-----END CERTIFICATE-----",begin)+len("-----END CERTIFICATE-----")
        self.ca.write_text(pem[begin:end]+"\n")
        self.cfg={"gate03_run_id":"gate03-lab-07-FIXTURE","gate03_acceptance_ref":"fixture","opa_image":"example.invalid/opa@sha256:"+"c"*64,
              "opa_version":"1.2.3","opa_review_ref":"fixture","ca_file":str(self.ca),"ca_sha256":c.sha(self.ca.read_bytes()),
              "local_https_port":18444,"maximum_probe_age_minutes":60}
        self.evidence=self.base/"evidence"; self.evidence.mkdir()
        self.uids={n:str(uuid4()) for n in c.g1.NAMESPACES}
        ids={f"G01-{n:02}" for n in range(1,10)}|{"G01-10S","G01-11S","G01-12","G01-16"}
        ids|={f"G01-10D{i}" for i in range(1,len(self.lab["kong"]["deployments"])+1)}
        ids|={f"G01-11D{i}" for i in range(1,len(self.lab["gatekeeper"]["deployments"])+1)}
        ids|={f"G01-13.{i}" for i in range(1,7)}|{f"G01-15.{i}" for i in range(1,6)}
        fixture(self.evidence,self.p2["gate01_run_id"],{"gate":"01","phase":"final","lab_id":self.lab["lab_id"],
                     "configuration_sha256":c.config_hash(self.lab),"namespace_uids":self.uids},ids,FILES)
        self.g3=fixture(self.evidence,self.cfg["gate03_run_id"],{"gate":"03","phase":"final","lab_id":self.lab["lab_id"],
               "lab_config_sha256":c.config_hash(self.lab),"gate03_config_sha256":c.config_hash(self.p3),
               "gate02_run_id":self.p3["gate02_run_id"]},c.PREV_REQUIRED,G3_FILES)
        self.token_path=self.base/"private"/"token"; create_token(self.token_path); self.token=read_token(self.token_path)
        self.rel=self.base/"release"
        # Deliberate synthetic fixture: actual OPA compilation is tested separately if installed.
        with patch.object(release,"run_opa",return_value=None):
            self.meta=release.build(self.cfg,self.token,self.rel)
        self.raw=release.load_release(self.cfg,self.token,self.rel)[1]
        self.output=self.base/"render"
        self.plan=v.renderer.render(self.lab,self.p2,self.p3,self.cfg,self.evidence,self.token,self.rel,self.output)
    def checker(self,phase="verify",baseline=None):
        return v.Gate04(self.lab,self.p2,self.p3,self.cfg,phase,self.evidence,self.token_path,self.rel,self.output/"plan.json",baseline,"opa")

    def test_prerequisite_and_tamper(self):
        self.assertEqual(c.prior(self.evidence,self.lab,self.p2,self.p3,self.cfg),self.uids)
        (self.g3/"gate-report.md").write_text("tampered")
        with self.assertRaises(c.g1.CheckError): c.prior(self.evidence,self.lab,self.p2,self.p3,self.cfg)

    def test_token_private_no_overwrite(self):
        self.assertEqual(len(self.token),43)
        with self.assertRaises(FileExistsError): create_token(self.token_path)
        if os.name=="posix":
            self.token_path.chmod(0o644)
            with self.assertRaises(c.g1.CheckError): read_token(self.token_path)

    def test_release_integrity_and_no_raw_token(self):
        self.assertEqual(release.release_data(self.cfg,self.token)[0],self.meta["revision"])
        different="A"*43
        self.assertNotEqual(release.release_data(self.cfg,different)[0],self.meta["revision"])
        self.assertTrue(all(self.token not in x for x in self.raw.values()))
        self.assertEqual(json.loads(self.raw["data.json"])["runtime_api"]["token_sha256"],c.sha(self.token.encode()))
        with self.assertRaises(c.g1.CheckError): release.load_release(self.cfg,different,self.rel)
        (self.rel/"authz.rego").write_text("tampered")
        with self.assertRaises(c.g1.CheckError): release.load_release(self.cfg,self.token,self.rel)

    def test_local_opa_cli_version_guard(self):
        runner=subprocess.CompletedProcess(["opa"],0,"Version: 1.2.3\n","")
        with patch.object(release.subprocess,"run",return_value=runner) as cmd:
            release.run_opa(self.rel,"1.2.3")
            self.assertEqual(cmd.call_count,3)
        with patch.object(release.subprocess,"run",return_value=runner) as cmd:
            with self.assertRaises(c.g1.CheckError): release.run_opa(self.rel,"1.2.4")
            self.assertEqual(cmd.call_count,1)

    def test_build_stops_on_failed_opa(self):
        output=self.base/"failed-build"
        with patch.object(release,"run_opa",side_effect=c.g1.CheckError("fixture failure")):
            with self.assertRaises(c.g1.CheckError): release.build(self.cfg,self.token,output)
        self.assertFalse(output.exists())

    def test_render_six_no_secret_and_plan(self):
        files=list(self.output.glob("*.yaml")); self.assertEqual(len(files),6)
        self.assertTrue(all(self.token not in f.read_text() for f in files))
        docs=[json.loads(f.read_text()) for f in files]
        self.assertNotIn("Secret",[d["kind"] for d in docs])
        cm=json.loads((self.output/"opa-config.yaml").read_text())
        self.assertTrue(cm["immutable"]); self.assertEqual(cm["data"],self.raw)
        self.assertEqual(v.renderer.load_plan(self.output/"plan.json",self.lab,self.cfg,self.meta),self.plan)
        with self.assertRaises(FileExistsError): v.renderer.render(self.lab,self.p2,self.p3,self.cfg,self.evidence,self.token,self.rel,self.output)

    def test_runtime_hardening_and_probe(self):
        runtime=v.renderer.runtime_objects(self.lab,self.cfg,self.meta,self.raw)["opa-deployment.yaml"]["spec"]["template"]["spec"]
        self.assertTrue(v.safe_pod(copy.deepcopy(runtime),runtime))
        for change in ("privileged","sidecar","changed_args","unexpected_volume"):
            actual=copy.deepcopy(runtime)
            if change=="privileged": actual["containers"][0]["securityContext"]["privileged"]=True
            if change=="sidecar": actual["containers"].append(copy.deepcopy(actual["containers"][0]))
            if change=="changed_args": actual["containers"][0]["args"].remove("--authorization=basic")
            if change=="unexpected_volume": actual["volumes"][0]["hostPath"]={"path":"/"}
            self.assertFalse(v.safe_pod(actual,runtime),change)

    def test_service_and_replica_matrix(self):
        for mode,count in (("service",6),("replica",51)):
            run=str(uuid4()); data=records(mode,run,self.meta["revision"])
            self.assertEqual(len(data),count)
            self.assertTrue(v.expected_records(data,mode,run,self.meta["revision"])[0])
            self.assertFalse(v.expected_records(data[:-1],mode,run,self.meta["revision"])[0])
            data[1]["revision"]="sha256:stale"
            self.assertFalse(v.expected_records(data,mode,run,self.meta["revision"])[0])

    def test_exact_boolean_and_indeterminate(self):
        self.assertEqual(interpret(200,b'{"result":true}'),Decision.ALLOW)
        self.assertEqual(interpret(200,b'{"result":false}'),Decision.DENY)
        for body in ('{}','{"result":1}','{"result":"true"}','{"result":null}','{"result":true,"result":false}','{"result":true,"extra":1}','bad'):
            self.assertEqual(interpret(200,body),Decision.INDETERMINATE,body)
        for status in (401,403,503,None):
            self.assertEqual(interpret(status,'{"result":true}'),Decision.INDETERMINATE)
        self.assertEqual(v.check_api.classify(200,{"result":True},200,"deny",self.meta["revision"]),"invalid_result")

    def test_api_probe_stops_on_unexpected_mutation(self):
        run=str(uuid4()); expected=v.check_api.cases("replica"); index=next(i for i,x in enumerate(expected) if x[0]=="data-put-blocked")
        responses=[]
        for _,_,_,_,_,status,kind in expected[:index+1]:
            obj={} if kind=="health" else {"result":self.meta["revision"]} if kind=="revision" else {"result":False} if kind=="deny" else None
            responses.append((status,obj))
        responses[-1]=(204,None)
        with patch.object(v.check_api,"fetch",side_effect=responses) as f:
            actual=v.check_api.run(c.service_host(self.lab),8181,self.ca.read_text(),self.token,self.meta["revision"],"replica",run)
            self.assertEqual(f.call_count,index+1)
            self.assertEqual(actual[-1]["observed"],"unexpected_status")
            self.assertNotIn(self.token,json.dumps(actual))

    def test_canary_tests_require_approval(self):
        chk=self.checker()
        with self.assertRaises(c.g1.CheckError): chk.replica_tests()

    def test_wrong_context_stops_before_remote(self):
        chk=self.checker("preflight")
        with patch.object(v.shutil,"which",return_value="/fake"),patch.object(v,"run_opa",return_value=None),patch.object(c.g1,"run_command",return_value=(0,"wrong")) as cmd:
            chk.run()
        self.assertEqual(chk.results[-1].check_id,"G04-04")
        self.assertEqual(chk.results[-1].status,"FAIL")
        cmd.assert_called_once_with(["kubectl","config","current-context"],25)

    def test_live_release_drift(self):
        chk=self.checker(); chk.prerequisite()
        live={}
        for x in chk.objects.values():
            z=copy.deepcopy(x); z["metadata"]["uid"]=str(uuid4()); live[x["kind"].lower()]=z
        live["service"]["spec"]["clusterIP"]="10.0.0.10"
        live["deployment"]["metadata"]["generation"]=1
        live["deployment"]["status"]={"observedGeneration":1,"replicas":2,"updatedReplicas":2,"readyReplicas":2,"availableReplicas":2}
        with patch.object(chk,"kj",side_effect=lambda *args:live[args[1]]):
            self.assertTrue(chk.live_runtime()[0])
            live["configmap"]["data"]["authz.rego"]="changed"
            self.assertFalse(chk.live_runtime()[0])

    def test_recovery_exactly_one_recreated(self):
        chk=self.checker(); chk.prerequisite(); chk.plan=self.plan
        chk.object_uids={"deployment":str(uuid4()),"configmap":str(uuid4())}
        chk.replica_uids={"opa-a":str(uuid4()),"opa-b":str(uuid4())}; chk.probe_uid=str(uuid4())
        for i in v.VERIFY_IDS: chk.results.append(c.g1.Result(i,"fixture",[],"PASS","fixture"))
        self.assertEqual(v.report(chk),0)
        base=next(p.name for p in self.evidence.iterdir() if p.name.startswith("gate04-"))
        final=self.checker("final",base); final.prerequisite()
        final.object_uids=chk.object_uids; final.replica_uids={"opa-a":chk.replica_uids["opa-a"],"opa-c":str(uuid4())}
        final.plan=dict(self.plan,probe_run_id=str(uuid4())); final.probe_uid=str(uuid4())
        self.assertTrue(final.recovery()[0])
        final.replica_uids={"opa-x":str(uuid4()),"opa-y":str(uuid4())}
        self.assertFalse(final.recovery()[0])

    def test_endpoint_set_mismatch(self):
        chk=self.checker(); chk.prerequisite(); chk.object_uids={"deployment":str(uuid4())}
        rsuid=str(uuid4()); expected=chk.objects["opa-deployment.yaml"]["spec"]["template"]
        pods=[]
        for n in ("opa-a","opa-b"):
            pods.append({"metadata":{"name":n,"uid":str(uuid4()),"labels":c.labels(self.lab),"annotations":{"daneel.lab/policy-revision":self.meta["revision"]},
                     "ownerReferences":[{"kind":"ReplicaSet","name":"opa-rs","uid":rsuid,"controller":True}]},
                     "spec":copy.deepcopy(expected["spec"]),"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}})
        rs={"metadata":{"uid":rsuid,"ownerReferences":[{"kind":"Deployment","uid":chk.object_uids["deployment"],"controller":True}]}}
        eps=[{"conditions":{"ready":True},"addresses":["10.1.0."+str(i)],"targetRef":{"kind":"Pod","namespace":c.NS,"name":p["metadata"]["name"],"uid":p["metadata"]["uid"]}} for i,p in enumerate(pods,1)]
        slices=[{"ports":[{"name":"https","port":8181,"protocol":"TCP"}],"endpoints":eps}]
        def response(*a):
            return {"items":pods} if a[1]=="pods" else rs if a[1]=="replicaset" else {"items":slices}
        with patch.object(chk,"kj",side_effect=response):
            self.assertTrue(chk.ready_replicas()[0]); eps.pop()
            self.assertFalse(chk.ready_replicas()[0])

    @unittest.skipUnless(shutil.which("openssl"),"OpenSSL not available")
    def test_actual_local_tls_hostname(self):
        host=c.service_host(self.lab); cert=self.base/"cert.pem"; key=self.base/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN="+host,
                        "-addext","subjectAltName=DNS:"+host,"-keyout",str(key),"-out",str(cert)],
                        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args): pass
            def do_GET(self):
                self.send_response(200); self.end_headers(); self.wfile.write(b'{}')
        server=HTTPServer(("127.0.0.1",0),Handler)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert,key)
        server.socket=ctx.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
        try:
            client=ssl.create_default_context(cafile=str(cert))
            self.assertEqual(v.check_api.fetch(host,server.server_port,client,True,"GET","/health",None,None),(200,{}))
            self.assertEqual(v.check_api.fetch("wrong.lab.example",server.server_port,client,True,"GET","/health",None,None),(None,None))
            self.assertEqual(v.check_api.fetch(host,server.server_port,ssl.create_default_context(),True,"GET","/health",None,None),(None,None))
        finally: server.shutdown(); server.server_close(); thread.join()

    @unittest.skipUnless(shutil.which("opa"),"OPA CLI absent; students must run actual Rego checks")
    def test_real_rego_with_available_opa_v1(self):
        out=subprocess.run(["opa","version"],capture_output=True,text=True,check=True).stdout
        import re
        match=re.search(r"^Version:\s*(1\.\d+\.\d+)\s*$",out,re.M)
        if not match: self.skipTest("Installed OPA is not a stable v1 CLI")
        cfg=dict(self.cfg,opa_version=match.group(1))
        meta=release.build(cfg,self.token,self.base/"actual-rego")
        self.assertEqual(meta["local_opa_check_and_test"],"PASS")

if __name__=="__main__": unittest.main()
