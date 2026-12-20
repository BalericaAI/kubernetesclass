"""Synthetic inventory/evidence tests plus real loopback HTTP server (no cloud)."""
from __future__ import annotations
from copy import deepcopy
import contextlib
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from uuid import uuid4
from unittest.mock import patch
from types import SimpleNamespace
import uvicorn
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate07-pep"))
import gate07_common as c
v=c.module("gate07_validator_test",ROOT/"gates/gate07-pep/validate.py")
sys.path.pop(0)
sys.path.insert(0,str(ROOT/"apps/pep"))
from pep.main import deployed_app
from pep.config import Settings
sys.path.pop(0)
REV="sha256:"+"a"*64

class Gate07ValidatorTests(unittest.TestCase):
    def setUp(self):
        self.lab={"lab_id":"lab-07","dns_target":"kubernetes.default.svc.cluster.local"}
        self.p2={"kingdoms_image":"example.invalid/k@sha256:"+"f"*64}
        self.c7={"gate06_run_id":"gate06-lab-07-FIXTURE","gate06_acceptance_ref":"fixture","pep_review_ref":"fixture",
                 "pep_image":"example.invalid/pep@sha256:"+"b"*64,"pep_source_sha256":c.source_digest()}
        self.release={"revision":REV}
        self.run=str(uuid4())
        self.objects=v.r7.objects7(self.lab,self.p2,self.c7,self.release,self.run)
    def test_render_private_no_tokens_no_test_code(self):
        d=self.objects["pep-deployment.yaml"]; s=self.objects["pep-service.yaml"]
        self.assertEqual(d["metadata"]["namespace"],"ops")
        self.assertEqual(s["spec"]["type"],"ClusterIP")
        self.assertEqual(d["spec"]["template"]["spec"]["containers"][0]["env"],[{"name":"EXPECTED_POLICY_REVISION","value":REV}])
        self.assertFalse(d["spec"]["template"]["spec"]["automountServiceAccountToken"])
        self.assertFalse(d["spec"]["template"]["spec"].get("volumes"))
        self.assertEqual(len(self.objects),5)
        self.assertNotIn("tests/",(ROOT/"apps/pep/Dockerfile").read_text())
    def test_safe_pod_reject_privilege_mount_and_extra_env(self):
        expect=self.objects["pep-deployment.yaml"]["spec"]["template"]["spec"]
        self.assertTrue(v.safe_pod7(deepcopy(expect),expect))
        for mut in ("mount","env","root","host","container"):
            actual=deepcopy(expect); container=actual["containers"][0]
            if mut=="mount": actual["volumes"]=[{"name":"secret","secret":{"secretName":"bad"}}]
            elif mut=="env": container["env"].append({"name":"MOCK_ALLOW","value":"true"})
            elif mut=="root": actual["securityContext"]["runAsUser"]=0
            elif mut=="host": actual["hostNetwork"]=True
            else: actual["containers"].append(deepcopy(container))
            self.assertFalse(v.safe_pod7(actual,expect))
    def test_source_hash_and_plan_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"config"; f.write_text(json.dumps(self.c7))
            self.assertEqual(c.config7(f,self.lab),self.c7)
            f.write_text(json.dumps(dict(self.c7,pep_source_sha256="0"*64)))
            with self.assertRaises(c.g1.ConfigError): c.config7(f,self.lab)
            plan=v.r7.make_plan(self.lab,self.c7,self.release,self.run)
            f.write_text(json.dumps(plan)); self.assertEqual(v.r7.load_plan(f,self.lab,self.c7,self.release),plan)
            f.write_text(json.dumps(dict(plan,policy_revision="sha256:"+"0"*64)))
            with self.assertRaises(c.g1.CheckError): v.r7.load_plan(f,self.lab,self.c7,self.release)
    def mock_records(self):
        return [{"run_id":self.run,"case_id":name,"status":status,"observed":kind,"trace_id":None if kind in ("health","locked") else str(uuid4())}
                for name,_,_,_,_,status,kind in v.api.cases()]
    def test_probe_records_exact_and_no_duplicate_trace(self):
        records=self.mock_records()
        self.assertEqual(len(records),32)
        self.assertTrue(v.expected_records(records,self.run)[0])
        self.assertFalse(v.expected_records(records[:-1],self.run)[0])
        changed=deepcopy(records); changed[2]["status"]=200
        self.assertFalse(v.expected_records(changed,self.run)[0])
        changed=deepcopy(records); changed[3]["trace_id"]=changed[2]["trace_id"]
        self.assertFalse(v.expected_records(changed,self.run)[0])
    def test_correlated_rejected_events_and_missing(self):
        records=self.mock_records()
        ev=[{"schema_version":"1","trace_id":r["trace_id"],"event_id":str(uuid4()),"timestamp":"2026-12-19T00:00:00+00:00",
             "source":"pep","event_type":"request_rejected","reason_code":r["observed"],"http_status":r["status"]} for r in records if r["trace_id"]]
        raw="\n".join(json.dumps(x) for x in ev)
        self.assertTrue(v.check_events(records,raw)[0])
        self.assertFalse(v.check_events(records,"\n".join(json.dumps(x) for x in ev[:-1]))[0])
        self.assertFalse(v.check_events(records,raw+"\n"+json.dumps(dict(ev[0],event_type="execution_outcome")))[0])
    def test_final_requires_preflight(self):
        a=SimpleNamespace(phase="final",preflight_run=None)
        g=v.Gate07(a,self.lab,self.p2,{}, {},{}, {},self.c7)
        with patch.object(v,"accepted6",return_value=(self.release,{}, {}, {})):
            with self.assertRaises(c.g1.CheckError): g.prerequisite()
    def test_loopback_http_probe_and_events(self):
        # Real local Uvicorn socket; no external traffic. Port bound by OS.
        app=deployed_app(Settings(REV))
        server=uvicorn.Server(uvicorn.Config(app,host="127.0.0.1",port=0,log_level="warning",access_log=False,proxy_headers=False))
        sock=socket.socket(); sock.bind(("127.0.0.1",0)); sock.listen(32); port=sock.getsockname()[1]
        capture=io.StringIO()
        with contextlib.redirect_stdout(capture):
            t=threading.Thread(target=server.run,kwargs={"sockets":[sock]},daemon=True)
            t.start()
            try:
                end=time.monotonic()+5
                while not server.started and time.monotonic()<end: time.sleep(.02)
                self.assertTrue(server.started)
                records=v.api.run("127.0.0.1",self.run,port)
                self.assertTrue(v.expected_records(records,self.run)[0],records[-1:])
            finally:
                server.should_exit=True; t.join(5); sock.close()
        self.assertFalse(t.is_alive())
        self.assertTrue(v.check_events(records,capture.getvalue())[0])

if __name__=="__main__": unittest.main()
