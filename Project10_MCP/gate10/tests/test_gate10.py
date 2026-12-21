"""No external network or live GKE. Construct authentic source manifests and synthetic evidence."""
import sys, unittest, uuid, copy, json, asyncio
from tempfile import TemporaryDirectory
from pathlib import Path
from types import SimpleNamespace
BASE=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(BASE/n) for n in ("gate10/scripts","gate09/tests")]
from validate_gate10 import check_register
from fixture_harness import run_suite, CASES
from gate10_common import *
from test_gate09 import cfg_fixture, plan
from test_gate05 import fixture
from test_gate06 import jwt_fixture

class Gate10(unittest.TestCase):
    def test_fixture_and_traceability(self):
        self.assertEqual(len(check_register()),15)
        rows=asyncio.run(run_suite());self.assertEqual(len(rows),29)
        self.assertTrue(all(r["status"]=="PASS" for r in rows),rows)
        self.assertEqual(sum(r["backend_calls"] for r in rows),2)
        self.assertEqual(sum(r["backend_calls"]==0 for r in rows),27)
    def test_forward_rename_only_public_refs(self):
        cfg={"kind":"ConfigMap","metadata":{"name":"p10-gate09-mcp-code","labels":{"managed-by":"gate09"}},"data":{"code":"p10-gate09-preserved"}}
        r=rename(cfg);self.assertEqual(r["metadata"]["name"],"p10-gate10-mcp-code")
        self.assertEqual(r["data"],cfg["data"])
        dep={"kind":"Deployment","spec":{"template":{"spec":{"volumes":[{"configMap":{"name":"p10-gate09-mcp-code"}},{"secret":{"secretName":"p10-gate09-mcp-server"}},{"configMap":{"name":"p10-gate07-policy"}}]}}}}
        new=rename(dep);self.assertIn("p10-gate10-mcp-server",json.dumps(new));self.assertIn("p10-gate07-policy",json.dumps(new))
        self.assertIn("p10-gate09-mcp-server",json.dumps(dep))
    def test_probe_isolation(self):
        g1,g2,_=cfg_fixture();_,directory,_,_,_=jwt_fixture()
        with TemporaryDirectory() as tmp:
            _,_,certs,_=fixture(tmp);certs["bootstrap-root"]=certs["root"]
            o=probes(Settings(run_id="0123456789"),g1,g2,plan(),certs,directory,{"dataplane_v2":True})
            for actor,k in (("falcon","01-falcon.json"),("lindworm","02-lindworm.json")):
                j=o[k][0];spec=j["spec"]["template"]["spec"]
                self.assertEqual([v["secret"]["secretName"] for v in spec["volumes"] if "secret" in v],["p10-gate10-"+actor+"-enrollment"])
                self.assertFalse(spec["automountServiceAccountToken"]);self.assertEqual(spec["serviceAccountName"],"gate10-probe-sa")
                self.assertEqual(spec["containers"][0]["args"],[actor,"0123456789","threat"])
                self.assertEqual(next(v for v in spec["volumes"] if v["name"]=="rotation")["emptyDir"]["medium"],"Memory")
                self.assertIn("live_probe.py",next(v for v in o["00-config.json"] if v["metadata"]["name"]=="p10-gate10-probe")["data"])
            self.assertFalse(any("PRIVATE KEY" in json.dumps(x) for x in o["00-config.json"]))
    def test_synthetic_live_correlator(self):
        snap=plan();principal={"client_id":"p10-agent","subject":"fixture","san":"agent.example"};rev="c"*64
        rows=[{"event":"cert","serial":"AA","spki_sha256":"a"*64,"cert_sha256":"b"*64}];gw=[];mcp=[];backend=[]
        def bind(status):
            gid=uuid.uuid4().hex;pid=uuid.uuid4().hex
            gw.append({"event":"gateway_request","request_id":gid,"probe_id":pid,"status":status,"client_verify":"SUCCESS","client_serial":"AA","tls_protocol":"TLSv1.3","identity_allowed":1,"upstream_status":str(status)})
            mcp.append({"event":"edge_certificate_verified","gateway_request_id":gid,"spki_sha256":"a"*64,"client_cert_sha256":"b"*64,"peer_sha256":"d"*64,"client_identity":principal["san"]})
            return {"gateway_request_id":gid,"probe_id":pid}
        for phase in ("initial","recovery"):
            traces=[]
            for kingdom,allow in (("falcon",True),("lindworm",False)):
                t=bind(200);gid=t["gateway_request_id"];did=str(uuid.uuid4());rid=str(uuid.uuid4())
                t.update(kingdom=kingdom,expected="allow" if allow else "deny");t["receipt_id" if allow else "decision_id"]=rid if allow else did
                traces.append(t)
                mcp.append({"event":"oauth_decision","gateway_request_id":gid,"decision":"allow","oauth_client":"p10-agent","oauth_subject":"fixture"})
                b={"gateway_request_id":gid,"policy_revision":rev,"tool":"get_kingdom_status","oauth_client":"p10-agent","oauth_subject":"fixture","resource":{"kind":"kingdom","target":"status","kingdom":kingdom},"decision_id":did}
                mcp.append({"event":"policy_decision",**b,"allow":allow,"reason":"explicit_grant" if allow else "default_deny"})
                if allow:
                    mcp.extend([{"event":"policy_dispatch",**b},{"event":"policy_receipt",**b,"receipt_id":rid},{"event":"tool_dispatch","request_id":rid,"kingdom":kingdom,"operation":"get_kingdom_status"}])
                    backend.append({"event":"backend_operation","request_id":rid,"operation":"get_kingdom_status","kingdom":kingdom,"outcome":"success","reason":"simulated"})
            rows.append({"event":phase,"principal":principal,"traces":traces})
        for kind in ("missing","malformed"):
            t=bind(401);rows.append({"event":"oauth_negative","status":401,"kind":kind,**t});mcp.append({"event":"oauth_decision","gateway_request_id":t["gateway_request_id"],"decision":"deny","status":401,"reason":kind+"_token"})
        for rnd in (1,2):
            for target in ("gateway","mcp","falcon","lindworm"):
                for k in ("service","pod"):
                    s=snap["targets"][target];rows.append({"event":"tcp","target":target,"kind":k,"round":rnd,"ip":s[k+"_ip"],"port":s[k+"_port"],"result":"connected" if target=="gateway" else "timeout","elapsed_ms":5 if target=="gateway" else 2500})
        rows.append({"event":"complete","status":"PASS"})
        def check(rows=rows,mcp=mcp,backend=backend):
            return correlate(rows,gw,mcp,backend,"falcon",principal,rev,snap,"d"*64)
        self.assertEqual(len(check()["receipt_ids"]),2)
        bad=copy.deepcopy(mcp);deny=next(r for r in bad if r.get("event")=="policy_decision" and not r["allow"])
        bad.append({"event":"policy_dispatch","gateway_request_id":deny["gateway_request_id"],"decision_id":deny["decision_id"]})
        with self.assertRaises(ValueError):check(mcp=bad)
        with self.assertRaises(ValueError):check(backend=backend[:-1])
        bad=copy.deepcopy(rows);next(r for r in bad if r["event"]=="tcp" and r["target"]=="mcp")["result"]="connected"
        with self.assertRaises(ValueError):check(rows=bad)
if __name__=="__main__":unittest.main()
