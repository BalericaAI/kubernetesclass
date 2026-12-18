"""Tests for shared backend, independent HTTP case runner, and evidence correlation."""
from __future__ import annotations

import contextlib
import copy
import datetime as dt
import io
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"apps/kingdoms"))
sys.path.insert(0,str(ROOT/"gates/gate02-backends"))
from kingdoms.config import Settings, PORTS
from kingdoms.main import create_app
from fastapi.testclient import TestClient
from common import g1, probe
import validate as validator


class TestBackend(unittest.TestCase):
    def setUp(self):
        self.instances={r:uuid4() for r in PORTS}
        self.clients={r:TestClient(create_app(Settings(r,p,self.instances[r]))) for r,p in PORTS.items()}

    def test_settings_reject_identity_or_port(self):
        for values in ({"KINGDOM":"unknown","PORT":"12000"},{"KINGDOM":"falcon","PORT":"3653"},{"KINGDOM":"lindworm","PORT":"3653","POD_UID":"invalid"}):
            with self.assertRaises(ValueError):
                Settings.from_env(values)

    def test_settings_accept_reviewed_ports(self):
        for resource,port in PORTS.items():
            cfg=Settings.from_env({"KINGDOM":resource,"PORT":str(port),"POD_UID":str(self.instances[resource])})
            self.assertEqual(cfg.instance,self.instances[resource])
            self.assertEqual(cfg.port,port)

    def test_health_does_not_create_receipt(self):
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            for resource,client in self.clients.items():
                for path,status in (("/healthz","ok"),("/readyz","ready")):
                    r=client.get(path)
                    self.assertEqual(r.status_code,200)
                    self.assertEqual(r.json(),{"resource":resource,"status":status})
        self.assertEqual(out.getvalue(),"")

    def test_all_operations_emit_identical_receipts(self):
        for resource,client in self.clients.items():
            for method,operation in (("GET","read"),("GET","status"),("POST","write"),("POST","restart"),("DELETE","delete")):
                trace=str(uuid4())
                out=io.StringIO()
                with contextlib.redirect_stdout(out):
                    r=client.request(method,"/"+operation,headers={"X-Trace-ID":trace,"Authorization":"synthetic-not-to-be-logged"})
                self.assertEqual(r.status_code,200,(resource,operation,r.text))
                obj=r.json()
                self.assertTrue(probe.valid_receipt(obj,resource,operation,trace))
                self.assertEqual(obj,json.loads(out.getvalue()))
                self.assertEqual(obj["backend_instance"],str(self.instances[resource]))
                self.assertEqual(obj["effect"],"none")
                self.assertNotIn("synthetic-not-to-be-logged",out.getvalue())

    def test_missing_trace_generated(self):
        with contextlib.redirect_stdout(io.StringIO()):
            r=self.clients["falcon"].get("/read")
        self.assertTrue(probe.canonical_uuid(r.json()["trace_id"]))

    def test_duplicate_trace_rejected(self):
        trace=str(uuid4())
        with contextlib.redirect_stdout(io.StringIO()) as out:
            r=self.clients["falcon"].get("/read",headers=[("X-Trace-ID",trace),("X-Trace-ID",trace)])
        self.assertEqual(r.status_code,400)
        self.assertEqual(out.getvalue(),"")

    def test_invalid_requests_no_receipts(self):
        c=self.clients["falcon"]
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(c.post("/read").status_code,405)
            self.assertEqual(c.get("/unknown").status_code,404)
            self.assertEqual(c.get("/read",headers={"X-Trace-ID":"invalid"}).status_code,400)
            self.assertEqual(c.post("/write",json={"operation":"real-mutation"}).status_code,400)
            self.assertEqual(c.get("/status?extra=1").status_code,400)
            self.assertEqual(c.get("/read/").status_code,404)
            self.assertEqual(c.get("/docs").status_code,404)
        self.assertEqual(out.getvalue(),"")

    def test_repeated_trace_is_correlation_not_idempotency(self):
        trace=str(uuid4())
        with contextlib.redirect_stdout(io.StringIO()):
            a=self.clients["falcon"].post("/restart",headers={"X-Trace-ID":trace}).json()
            b=self.clients["falcon"].post("/restart",headers={"X-Trace-ID":trace}).json()
        self.assertEqual(a["trace_id"],b["trace_id"])
        self.assertNotEqual(a["event_id"],b["event_id"])

    def fixture(self):
        # Actual ASGI application tests. Only probe transport is substituted;
        # all independently specified HTTP case expectations remain intact.
        run_id=str(uuid4())
        records=[]
        logs={}
        for resource,client in self.clients.items():
            def fetch(url,method,headers,body):
                response=client.request(method,url.replace("http://local",""),headers=headers,content=body)
                return response.status_code,response.json() if response.status_code==200 else None
            out=io.StringIO()
            with patch.object(probe,"fetch",fetch),contextlib.redirect_stdout(out):
                for case in probe.CASES:
                    rec,ok=probe.execute_case(resource,"http://local",case,run_id)
                    self.assertTrue(ok,(resource,case,rec))
                    records.append(rec)
            logs[resource]=out.getvalue()
        raw="\n".join(json.dumps(r) for r in records)
        uids={r:str(i) for r,i in self.instances.items()}
        return raw,run_id,logs,uids

    def test_24_cases_and_independent_10_receipts(self):
        raw,run,logs,uids=self.fixture()
        records,receipts=validator.parse_probe_records(raw,run)
        self.assertEqual(len(records),24)
        self.assertEqual(len(receipts),10)
        self.assertTrue(validator.correlate(records,receipts,logs,uids)[0])

    def test_missing_case_and_duplicate_rejected(self):
        raw,run,_,_=self.fixture()
        for altered in ("\n".join(raw.splitlines()[:-1]),raw+"\n"+raw.splitlines()[0]):
            with self.assertRaises(g1.CheckError):
                validator.parse_probe_records(altered,run)

    def test_invalid_receipt_rejected(self):
        raw,run,_,_=self.fixture()
        records=[json.loads(x) for x in raw.splitlines()]
        next(r for r in records if r["receipt"])["receipt"]["effect"]="unexpected"
        with self.assertRaises(g1.CheckError):
            validator.parse_probe_records("\n".join(json.dumps(r) for r in records),run)

    def test_missing_receipt_is_inconclusive(self):
        raw,run,logs,uids=self.fixture()
        records,receipts=validator.parse_probe_records(raw,run)
        logs["falcon"]=""
        with self.assertRaises(g1.CheckError):
            validator.correlate(records,receipts,logs,uids)

    def test_duplicate_receipt_is_inconclusive(self):
        raw,run,logs,uids=self.fixture()
        records,receipts=validator.parse_probe_records(raw,run)
        logs["falcon"]+=logs["falcon"].splitlines()[0]+"\n"
        with self.assertRaises(g1.CheckError):
            validator.correlate(records,receipts,logs,uids)

    def test_rejected_valid_trace_cannot_have_execution_receipt(self):
        raw,run,logs,uids=self.fixture()
        records,receipts=validator.parse_probe_records(raw,run)
        event=copy.deepcopy(receipts[0])
        event["event_id"]=str(uuid4())
        event["trace_id"]=records[("falcon","wrong-method")]["trace_id"]
        logs["falcon"]+=json.dumps(event)+"\n"
        self.assertFalse(validator.correlate(records,receipts,logs,uids)[0])

    def test_wrong_pod_uid_rejected(self):
        raw,run,logs,uids=self.fixture()
        records,receipts=validator.parse_probe_records(raw,run)
        uids["falcon"]=str(uuid4())
        with self.assertRaises(g1.CheckError):
            validator.correlate(records,receipts,logs,uids)


if __name__=="__main__":
    unittest.main()
