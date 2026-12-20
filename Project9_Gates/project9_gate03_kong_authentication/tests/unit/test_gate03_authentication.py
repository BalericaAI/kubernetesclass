"""Local tests: synthetic receipts, Kubernetes object templates, evidence and TLS."""
from __future__ import annotations
import copy
import datetime as dt
import email.message
import hashlib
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
sys.path.insert(0,str(ROOT/"gates/gate03-kong-authentication"))
import gate03_common as c
import credentials
sys.path.pop(0)

def file_module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec); sys.modules[name]=mod
    spec.loader.exec_module(mod); return mod
sys.path.insert(0,str(ROOT/"gates/gate03-kong-authentication"))
v=file_module("gate03_validator_for_tests",ROOT/"gates/gate03-kong-authentication/validate.py")
renderer=file_module("gate03_renderer_for_tests",ROOT/"gates/gate03-kong-authentication/render.py")
sys.path.pop(0)
observer=file_module("gate03_observer_for_tests",ROOT/"tests/integration/gate03_identity_observer.py")
g1fixture=file_module("g1_gate03_fixture",ROOT/"tests/unit/test_gate01_validator.py")

def observation(trace,user,consumer_id):
    return {"trace_id":trace,"username":user,"username_count":1,"consumer_id":consumer_id,"consumer_id_count":1,
            "apikey_present":False,"anonymous_present":False,"credential_identifier_present":True,"forged_credential_identifier_present":False}
def mock_matrix(rotated):
    uids={r:str(uuid4()) for r in c.probe.PORTS}; ids={u:str(uuid4()) for u in c.CONSUMERS}
    records=[]
    for ident,_,_,user,status,resource,op,_ in v.edge.cases(rotated):
        trace=str(uuid4()); obj=None
        if status==200 and resource=="identity": obj=observation(trace,user,ids[user])
        elif status==200:
            obj={"schema_version":"1","source":"backend","event_type":"backend_execution","trace_id":trace,
                 "event_id":str(uuid4()),"timestamp":dt.datetime.now(dt.timezone.utc).isoformat(),"resource":resource,
                 "operation":op,"backend_instance":uids[resource],"execution_outcome":"success",
                 "effect":"none","simulated":op in c.probe.MUTATIONS}
        records.append((ident,trace,status,obj))
    return uids,records

class TestGate03(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name)
        self.lab=c.g1.validate_config(g1fixture.config())
        self.previous={"gate01_run_id":"gate01-lab-07-TEST","gate01_acceptance_ref":"approval-fixture",
          "kingdoms_image":"example.invalid/kingdoms@sha256:"+"a"*64,"python_base_image":"example.invalid/python@sha256:"+"b"*64,
          "image_review_ref":"image-fixture","maximum_probe_age_minutes":60}
        self.ca=self.base/"ca.pem"; self.ca.write_text("test fixture, not a CA")
        self.cfg={"gate02_run_id":"gate02-lab-07-TEST","gate02_acceptance_ref":"approval-fixture","kong_review_ref":"kong-fixture",
                  "ingress_class":"kong","hostname":"gate03.lab.example","ca_file":str(self.ca),
                  "ca_sha256":c.sha(self.ca.read_bytes()),"local_https_port":18443}
        self.evidence=self.base/"evidence"; self.evidence.mkdir()
        self.make_prior()
    def make_prior(self):
        folder=self.evidence/self.cfg["gate02_run_id"]; folder.mkdir()
        meta={"run_id":folder.name,"gate":"02","phase":"final","lab_id":self.lab["lab_id"],
              "lab_config_sha256":c.config_hash(self.lab),"gate02_config_sha256":c.config_hash(self.previous),
              "image":self.previous["kingdoms_image"],"gate01_run_id":self.previous["gate01_run_id"],
              "namespace_uids":{r:str(uuid4()) for r in c.TARGETS},"deployment_uids":{r:str(uuid4()) for r in c.probe.PORTS}}
        (folder/"run-metadata.json").write_text(json.dumps(meta))
        (folder/"gate-results.json").write_text(json.dumps({"status":"PASS","checks":[{"check_id":i,"status":"PASS","mandatory":True} for i in c.READY_IDS]}))
        for n in c.G2_FILES-{"run-metadata.json","gate-results.json"}: (folder/n).write_text("synthetic")
        (folder/"sha256-manifest.txt").write_text("".join(f"{c.sha((folder/n).read_bytes())}  {n}\n" for n in sorted(c.G2_FILES)))
        return folder

    def test_prior_and_tamper(self):
        self.assertEqual(c.prerequisite(self.evidence,self.lab,self.previous,self.cfg)["gate"],"02")
        (self.evidence/self.cfg["gate02_run_id"]/"gate-report.md").write_text("tampered")
        with self.assertRaises(c.g1.CheckError): c.prerequisite(self.evidence,self.lab,self.previous,self.cfg)

    def test_ca_hash(self):
        self.assertEqual(c.ca_path(self.cfg),self.ca)
        self.ca.write_text("wrong")
        with self.assertRaises(c.g1.CheckError): c.ca_path(self.cfg)

    def test_objects_and_render(self):
        objects=c.all_objects(self.lab,self.previous,self.cfg)
        self.assertEqual(len(objects),12)
        self.assertEqual(len({c.object_file(o) for o in objects}),12)
        for o in objects:
            self.assertNotEqual(o["kind"],"Secret")
            if o["kind"]=="KongPlugin":
                self.assertEqual(o["config"],c.KEY_CONFIG)
                self.assertNotIn("anonymous",o["config"])
            if o["kind"]=="Ingress":
                self.assertEqual(o["metadata"]["annotations"]["konghq.com/protocols"],"https")
                self.assertEqual(o["spec"]["rules"][0]["host"],self.cfg["hostname"])
        out=self.base/"render"
        renderer.render(self.lab,self.previous,self.cfg,self.evidence,out)
        self.assertEqual(len(list(out.glob("*.yaml"))),12)
        self.assertTrue(all(json.loads(f.read_text())["kind"] for f in out.glob("*.yaml")))
        with self.assertRaises(FileExistsError): renderer.render(self.lab,self.previous,self.cfg,self.evidence,out)

    def test_secret_generation_rotation_and_no_overwrite(self):
        folder=self.base/"private"
        initial=credentials.generate(self.lab,folder,False)
        self.assertEqual(len(initial),3); keys={credentials.read_key(p) for p in initial}
        self.assertEqual(len(keys),3)
        new=credentials.generate(self.lab,folder,True)
        self.assertNotIn(credentials.read_key(new[0]),keys)
        self.assertEqual(json.loads(new[0].read_text())["metadata"]["labels"]["konghq.com/credential"],"key-auth")
        with self.assertRaises(c.g1.CheckError): credentials.generate(self.lab,folder,False)
        self.assertEqual(c.consumer_objects(self.lab,self.cfg,True)[0]["credentials"],["gate03-chewbacca-key-v2"])
        if os.name=="posix":
            new[0].chmod(0o644)
            with self.assertRaises(c.g1.CheckError): credentials.read_key(new[0])

    def test_observer_sanitizes(self):
        headers=email.message.Message(); trace=str(uuid4()); ident=str(uuid4())
        for k,x in [("X-Trace-ID",trace),("X-Consumer-Username","chewbacca"),("X-Consumer-ID",ident),
                    ("X-Credential-Identifier","never-echo-value")]: headers[k]=x
        result=observer.observe(headers)
        self.assertTrue(v.check_observation(result,trace,"chewbacca"))
        self.assertNotIn("never-echo-value",json.dumps(result))
        headers["x-consumer-username"]="darth-malgus"
        self.assertIsNone(observer.observe(headers)["username"])
        self.assertFalse(v.check_observation(observer.observe(headers),trace,"chewbacca"))

    def test_matrix_verified(self):
        for rotated,count,negative in ((False,49,13),(True,52,16)):
            uids,records=mock_matrix(rotated)
            ok,_,receipts,observations,ids,reject,clean=v.validate_records(records,rotated,uids)
            self.assertTrue(ok); self.assertEqual(len(clean),count); self.assertEqual(len(receipts),30)
            self.assertEqual(len(observations),6); self.assertEqual(len(ids),3); self.assertEqual(len(reject),negative)

    def test_spoof_or_leaked_key_fails(self):
        for field,value in (("username","darth-malgus"),("username_count",2),("apikey_present",True),("anonymous_present",True),("forged_credential_identifier_present",True)):
            uids,records=mock_matrix(False)
            idx=next(i for i,r in enumerate(records) if r[0]=="identity-chewbacca-spoof")
            records[idx][3][field]=value
            self.assertFalse(v.validate_records(records,False,uids)[0])

    def test_revocation_must_be_actual_rejection(self):
        uids,records=mock_matrix(True)
        idx=next(i for i,r in enumerate(records) if r[0]=="falcon-revoked")
        ident,tr,_,_=records[idx]; records[idx]=(ident,tr,200,None)
        self.assertFalse(v.validate_records(records,True,uids)[0])

    def test_independent_receipts_and_negative(self):
        uids,records=mock_matrix(False)
        _,_,receipts,observations,_,reject,_=v.validate_records(records,False,uids)
        logs={r:"\n".join(json.dumps(e) for e in receipts if e["resource"]==r) for r in uids}
        logs["identity"]="\n".join(json.dumps(e) for e in observations)
        self.assertTrue(v.independent_match(receipts,observations,reject,logs,uids)[0])
        unexpected=copy.deepcopy(receipts[0]); unexpected["trace_id"]=next(iter(reject))
        logs[unexpected["resource"]]+="\n"+json.dumps(unexpected)
        self.assertFalse(v.independent_match(receipts,observations,reject,logs,uids)[0])

    def test_wrong_context_stops(self):
        check=v.Gate03(self.lab,self.previous,self.cfg,"preflight",self.evidence,self.base,None)
        with patch.object(v.shutil,"which",return_value="/fake"),patch.object(c.g1,"run_command",return_value=(0,"wrong")) as cmd:
            check.run()
        self.assertEqual(check.results[-1].check_id,"G03-03")
        self.assertEqual(check.results[-1].status,"FAIL")
        cmd.assert_called_once_with(["kubectl","config","current-context"],25)

    def test_missing_baseline_stops(self):
        check=v.Gate03(self.lab,self.previous,self.cfg,"final",self.evidence,self.base,None)
        with self.assertRaises(c.g1.CheckError): check.compare_baseline()

    def test_live_manifest_drift_rejected(self):
        check=v.Gate03(self.lab,self.previous,self.cfg,"verify",self.evidence,self.base,None)
        objects={}
        for o in c.all_objects(self.lab,self.previous,self.cfg):
            o=copy.deepcopy(o)
            o["metadata"]["uid"]=str(uuid4())
            if o["kind"]=="Pod": o["status"]={"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}
            objects[c.object_id(o)]=o
        def kj(*args):
            _,kind,name,_,ns,*_=args
            return objects[(kind,ns,name)]
        with patch.object(check,"kj",side_effect=kj):
            self.assertTrue(check.live_objects()[0])
            objects[("kongplugin","falcon",c.PLUGIN)]["config"]["anonymous"]="fallback"
            self.assertFalse(check.live_objects()[0])

    def test_tls_reference_only_on_falcon(self):
        routes=[o for o in c.route_objects(self.lab,self.cfg) if o["kind"]=="Ingress"]
        tls=[o for o in routes if "tls" in o["spec"]]
        self.assertEqual(len(tls),1)
        self.assertEqual(tls[0]["metadata"]["namespace"],"falcon")
        self.assertEqual(tls[0]["spec"]["tls"],[{"hosts":[self.cfg["hostname"]],"secretName":c.TLS_SECRET}])

    def test_baseline_contains_actual_edge_checks(self):
        check=v.Gate03(self.lab,self.previous,self.cfg,"verify",self.evidence,self.base,None)
        check.proxy_uid=str(uuid4()); check.object_uids={"owned":str(uuid4())}
        check.consumer_ids={u:str(uuid4()) for u in c.CONSUMERS}
        for n in range(1,14):
            check.results.append(c.g1.Result(f"G03-{n:02}","fixture",[],"PASS","fixture"))
        # Synthetically passing report lacking actual edge/receipt evidence cannot be accepted.
        self.assertEqual(v.report(check),0)
        first=next(p.name for p in self.evidence.iterdir() if p.name!=self.cfg["gate02_run_id"])
        final=v.Gate03(self.lab,self.previous,self.cfg,"final",self.evidence,self.base,first)
        final.proxy_uid=check.proxy_uid; final.object_uids=check.object_uids
        with self.assertRaises(c.g1.CheckError): final.compare_baseline()

    def test_evidence_report(self):
        check=v.Gate03(self.lab,self.previous,self.cfg,"verify",self.evidence,self.base,None)
        check.add("G03-test","Test","TM-031","INCONCLUSIVE","Fixture")
        self.assertEqual(v.report(check),2)
        folder=next(p for p in self.evidence.iterdir() if p.name!=self.cfg["gate02_run_id"])
        self.assertEqual(set(f.name for f in folder.iterdir()),c.G3_FILES|{"sha256-manifest.txt"})

    @unittest.skipUnless(shutil.which("openssl"),"OpenSSL not available")
    def test_tls_hostname_and_ca_on_local_fixture(self):
        # Local synthetic server only; actual Kong/GKE semantics are not mocked as passing live evidence.
        cert=self.base/"cert.pem"; key=self.base/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=gate03.lab.example",
                        "-addext","subjectAltName=DNS:gate03.lab.example","-keyout",str(key),"-out",str(cert)],
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        class H(BaseHTTPRequestHandler):
            def log_message(self,*args): pass
            def do_GET(self):
                self.send_response(200); self.end_headers(); self.wfile.write(b'{"ok":true}')
        server=HTTPServer(("127.0.0.1",0),H)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert,key)
        server.socket=ctx.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
        try:
            client=ssl.create_default_context(cafile=str(cert))
            self.assertEqual(v.edge.fetch("gate03.lab.example",server.server_port,client,"GET","/",[]),(200,{"ok":True}))
            self.assertEqual(v.edge.fetch("wrong.lab.example",server.server_port,client,"GET","/",[]),(None,None))
            self.assertEqual(v.edge.fetch("gate03.lab.example",server.server_port,ssl.create_default_context(),"GET","/",[]),(None,None))
        finally:
            server.shutdown(); server.server_close(); thread.join()

if __name__=="__main__": unittest.main()
