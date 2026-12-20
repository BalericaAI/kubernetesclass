"""Actual FastAPI ASGI tests with deliberately isolated in-process adapters."""
from __future__ import annotations
import asyncio
from collections import Counter
import json
from pathlib import Path
import sys
import tempfile
import unittest
from uuid import uuid4
from datetime import datetime,timezone
from fastapi.testclient import TestClient
from starlette.datastructures import Headers

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"apps/pep"))
from pep.main import create_app,deployed_app
from pep.config import Settings
from pep.schemas import Identity,PolicyInput,ContractError
from pep.routing import load_routes,match_route,RequestRejected
from pep.identity import parse_trusted_kong_identity
from pep.policy_client import PolicyReply
from pep.backend_client import BackendReply
sys.path.pop(0)
REV="sha256:"+"a"*64
MATRIX=json.loads((ROOT/"tests/policy/gate06_matrix.json").read_text())["gate06_expected"]
METHODS={"read":"GET","status":"GET","write":"POST","restart":"POST","delete":"DELETE"}
class TestIdentity:
    def __init__(self,principal="chewbacca"): self.principal=principal
    async def resolve(self,request):
        # Test fixture only. Deliberately ignore every caller-supplied header.
        return Identity(principal=self.principal,consumer_id="12345678-1234-4234-8234-123456789abc")
class PolicySpy:
    def __init__(self,response=None,delay=0,exc=None):
        self.calls=[]; self.response=response; self.delay=delay; self.exc=exc
    async def decide(self,data):
        self.calls.append(data)
        if self.delay: await asyncio.sleep(self.delay)
        if self.exc: raise self.exc
        if self.response is not None: return self.response
        table={tuple(r[:3]):r[3] for r in MATRIX}
        allowed=table.get((data.principal,data.resource,data.operation),False)
        return PolicyReply(200,json.dumps({"result":allowed}).encode(),REV)
class BackendSpy:
    def __init__(self,response=None,delay=0,exc=None):
        self.calls=[]; self.response=response; self.delay=delay; self.exc=exc
    async def execute(self,route,trace):
        self.calls.append((route,trace))
        if self.delay: await asyncio.sleep(self.delay)
        if self.exc: raise self.exc
        if self.response is not None: return self.response
        doc={"schema_version":"1","trace_id":trace,"event_id":str(uuid4()),"timestamp":datetime.now(timezone.utc).isoformat(),
             "source":"backend","event_type":"backend_execution","resource":route.resource,"operation":route.operation,
             "backend_instance":str(uuid4()),"execution_outcome":"success","simulated":route.operation in {"write","restart","delete"},"effect":"none"}
        return BackendReply(200,json.dumps(doc).encode())
class Gate07Tests(unittest.TestCase):
    def setUp(self):
        self.routes=load_routes(ROOT/"requirements/routes.json")
    def fixture(self,principal="chewbacca",policy=None,backend=None,settings=None):
        p=policy if policy is not None else PolicySpy()
        b=backend if backend is not None else BackendSpy()
        events=[]
        app=create_app(settings or Settings(REV),identity=TestIdentity(principal),policy=p,backend=b,routes=self.routes,sink=events.append,locked=False)
        client=TestClient(app)
        self.addCleanup(client.close)
        return client,p,b,events
    def test_authorization_matrix_and_zero_backend_on_deny(self):
        counts=Counter()
        for principal,resource,op,expected in MATRIX:
            with self.subTest(principal=principal,resource=resource,operation=op):
                client,p,b,events=self.fixture(principal)
                r=client.request(METHODS[op],f"/{resource}/{op}")
                self.assertEqual(r.status_code,200 if expected else 403)
                self.assertEqual(len(p.calls),1)
                self.assertEqual(p.calls[0].model_dump(),{"schema_version":"1","trace_id":r.headers["x-trace-id"],"principal":principal,
                                                        "resource":resource,"operation":op,"method":METHODS[op]})
                self.assertEqual(len(b.calls),int(expected))
                self.assertEqual(events[0].decision,"allow" if expected else "deny")
                if expected:
                    self.assertEqual(b.calls[0][0].backend_service,resource+"-service")
                    self.assertEqual(b.calls[0][1],r.json()["trace_id"])
                    self.assertEqual(events[1].backend_event_id,r.json()["event_id"])
                else: self.assertEqual(len(events),1)
                counts[expected]+=1
        self.assertEqual(counts,{True:18,False:22})
    def test_policy_replies_fail_closed(self):
        invalid=[PolicyReply(401,b'{"result":true}',REV),PolicyReply(500,b'{}',REV),PolicyReply(True,b'{"result":true}',REV),
                 PolicyReply(200,b'{"result":true}',None),PolicyReply(200,b'{"result":true}',"sha256:"+"b"*64),
                 *[PolicyReply(200,body,REV) for body in (b'{}',b'null',b'[]',b'{"result":"true"}',b'{"result":1}',
                   b'{"result":null}',b'{"result":true,"result":false}',b'{"result":true,"extra":1}',b'{',b'\xff',b' '*8193)]]
        for rp in invalid:
            with self.subTest(reply=repr(rp)[:80]):
                c,p,b,events=self.fixture(policy=PolicySpy(rp))
                self.assertEqual(c.get("/falcon/read").status_code,503)
                self.assertEqual(len(p.calls),1); self.assertEqual(b.calls,[])
                self.assertEqual(events[0].decision,"indeterminate")
                self.assertIsNone(events[0].policy_revision)
    def test_policy_timeout_or_exception_no_dispatch(self):
        for policy in (PolicySpy(delay=.2),PolicySpy(exc=RuntimeError("private synthetic exception"))):
            c,p,b,events=self.fixture(policy=policy,settings=Settings(REV,.02,.1))
            self.assertEqual(c.get("/falcon/read").status_code,503)
            self.assertEqual(len(p.calls),1); self.assertFalse(b.calls)
            self.assertNotIn("private synthetic exception",events[0].model_dump_json())
    def test_backend_failure_is_not_denied_and_never_retried(self):
        for backend,expected in [(BackendSpy(delay=.2),504),(BackendSpy(exc=RuntimeError("private")),502),
                                 (BackendSpy(BackendReply(500,b'{}')),502),(BackendSpy(BackendReply(200,b'{"trace_id":"wrong"}')),502)]:
            c,p,b,events=self.fixture(backend=backend,settings=Settings(REV,.1,.02))
            self.assertEqual(c.post("/falcon/restart").status_code,expected)
            self.assertEqual(len(b.calls),1); self.assertEqual(events[0].decision,"allow")
            self.assertEqual(events[1].execution_outcome,"unknown")
    def test_invalid_requests_stop_before_policy(self):
        c,p,b,events=self.fixture()
        fixtures=[("GET","/unknown",{},None,404),("GET","/falcon/restart",{},None,405),("POST","/falcon/read",{},None,405),
                  ("GET","/falcon/read/",{},None,404),("GET","/falcon/read?x=1",{},None,400),
                  ("GET","/%66alcon/read",{},None,400),("GET","/falcon//read",{},None,400),
                  ("POST","/falcon/write",{},b'{}',400),("GET","/falcon/read",{"x-role":"admin"},None,400),
                  ("GET","/falcon/read",{"x-upstream-url":"http://example.invalid"},None,400),
                  ("GET","/falcon/read",{"apikey":"synthetic-private-key"},None,400),
                  ("GET","/falcon/read",{"x-http-method-override":"DELETE"},None,400)]
        for method,path,headers,body,status in fixtures:
            with self.subTest(path=path,headers=list(headers)):
                result=c.request(method,path,headers=headers,content=body)
                self.assertEqual(result.status_code,status)
        self.assertEqual(p.calls,[]); self.assertEqual(b.calls,[])
        self.assertNotIn("synthetic-private-key","".join(e.model_dump_json() for e in events))
    def test_identity_parser_never_trusts_header_alone(self):
        h=Headers({"x-consumer-username":"chopper","x-consumer-id":"12345678-1234-4234-8234-123456789abc"})
        with self.assertRaises(RequestRejected): parse_trusted_kong_identity(h,peer_verified=False)
        self.assertEqual(parse_trusted_kong_identity(h,peer_verified=True).principal,"chopper")
        for bad in [Headers({"x-consumer-username":"chopper"}),Headers({"x-consumer-username":"CHOPPER","x-consumer-id":"12345678-1234-4234-8234-123456789abc"}),
                    Headers(raw=[(b"x-consumer-username",b"chopper"),(b"x-consumer-username",b"darth-malgus"),(b"x-consumer-id",b"12345678-1234-4234-8234-123456789abc")]),
                    Headers({"x-consumer-username":"chopper","x-consumer-id":"12345678-1234-4234-8234-123456789abc","x-anonymous-consumer":"true"})]:
            with self.assertRaises(RequestRejected): parse_trusted_kong_identity(bad,peer_verified=True)
    def test_forged_header_cannot_change_verified_identity(self):
        c,p,b,events=self.fixture("hk-47")
        r=c.post("/falcon/write",headers={"x-consumer-username":"chewbacca","x-trace-id":"12345678-1234-4234-8234-123456789abc"})
        self.assertEqual(r.status_code,403); self.assertEqual(p.calls[0].principal,"hk-47")
        self.assertNotEqual(r.headers["x-trace-id"],"12345678-1234-4234-8234-123456789abc")
        self.assertFalse(b.calls)
    def test_unknown_valid_principal_denied(self):
        c,p,b,_=self.fixture("unknown")
        self.assertEqual(c.get("/falcon/read").status_code,403); self.assertFalse(b.calls)
    def test_deployed_entry_point_locked(self):
        with TestClient(deployed_app(Settings(REV))) as c:
            self.assertEqual(c.get("/healthz").json(),{"status":"ok"})
            self.assertEqual(c.get("/readyz").json(),{"status":"ready","accepting_operations":False})
            for (m,path),route in self.routes.items():
                r=c.request(m,path,headers={"x-consumer-username":"chewbacca","x-consumer-id":"12345678-1234-4234-8234-123456789abc"})
                self.assertEqual(r.status_code,503)
                self.assertEqual(r.json()["error"],"identity_boundary_unavailable")
    def test_route_contract_drift_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"routes.json"
            doc=json.loads((ROOT/"requirements/routes.json").read_text())
            doc["routes"][0]["backend_service"]="lindworm-service"
            p.write_text(json.dumps(doc))
            with self.assertRaises(ContractError): load_routes(p)
    def test_raw_path_missing_rejected(self):
        with self.assertRaises(RequestRejected): match_route(self.routes,"GET","/falcon/read",None,b"")
    def test_policy_input_forbids_role(self):
        with self.assertRaises(ValueError): PolicyInput(schema_version="1",trace_id=str(uuid4()),principal="chewbacca",resource="falcon",operation="read",method="GET",role="admin")

if __name__=="__main__": unittest.main()
