import asyncio,contextlib,io,json,sys,unittest,uuid
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import httpx
BASE=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(BASE/"gate07/scripts"),str(BASE/"gate06/tests"),str(BASE/"gate06/scripts"),str(BASE/"gate05/tests"),str(BASE/"gate05/scripts"),str(BASE/"gate04/tests"),str(BASE/"gate04/scripts"),str(BASE/"gate02/src")]
from test_gate06 import jwt_fixture
from test_gate05 import fixture,BackendTransport
from policy_contracts import *
from policy_mcp import PolicyDispatcher,IDENTITY,OAUTH,EdgeIdentity
from gate07_common import objects,Gate07Settings,policies,catalog,SECRETS
from oauth_contracts import Settings as OauthSettings,CLIENT,OTHER
from upstream_contracts import fingerprint,serial_hex
from matrix_contract import cases
from p10_mcp.dispatcher import DispatchError
class Gate07Tests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        _,self.directory,_,_,_=jwt_fixture()
        self.cat=catalog(self.directory);self.actor=self.directory.principals[0]
        self.query,_=PolicyInput.from_call(str(uuid.uuid4()),self.actor,"get_kingdom_status",{"kingdom":"falcon"})
    def test_matrix_contract(self):
        rows=cases("matrix")
        self.assertEqual(len(rows),32);self.assertEqual(sum(t[3]=="allow" for t in rows),8)
        for actor,tool,args,expected in rows:
            principal=next(x for x in self.directory.principals if x.client_id==actor)
            q,clean=PolicyInput.from_call(str(uuid.uuid4()),principal,tool,args)
            matched=any(g.client_id==actor and g.tool==tool and g.resource==q.resource for g in self.cat.grants)
            self.assertEqual(matched,expected=="allow")
            self.assertNotIn("value",q.model_dump_json())
        with self.assertRaises(ValueError):PolicyInput.from_call(str(uuid.uuid4()),self.actor,"get_kingdom_status",{"kingdom":"falcon","principal":"admin"})
        with self.assertRaises(ValueError):PolicyInput.from_call(str(uuid.uuid4()),self.actor,"get_kingdom_status",{"kingdom":"other"})
        with self.assertRaises(ValueError):PolicyInput.from_call(str(uuid.uuid4()),self.actor,"invented_tool",{})
        with self.assertRaises(ValueError):PolicyInput.from_call(str(uuid.uuid4()),self.actor,"write_kingdom_data",{"kingdom":"falcon","key":"mission"})
    async def test_pdp_strictness(self):
        good={"allow":True,"revision":self.cat.revision,"request_id":self.query.request_id}
        tests=[({"result":good},(True,"explicit_grant")),({"result":{**good,"allow":False}},(False,"default_deny")),
               ({"result":{**good,"allow":"true"}},(False,"pdp_invalid_response")),({"result":{**good,"allow":1}},(False,"pdp_invalid_response")),
               ({"result":{**good,"request_id":str(uuid.uuid4())}},(False,"pdp_invalid_response")),({"result":{**good,"revision":"0"*64}},(False,"pdp_invalid_response")),
               ({},(False,"pdp_invalid_response")),({"result":True},(False,"pdp_invalid_response")),({"result":{**good,"extra":True}},(False,"pdp_invalid_response"))]
        for data,expected in tests:
            with self.subTest(data=data):
                p=PDP(self.cat.revision,transport=httpx.MockTransport(lambda r:httpx.Response(200,json=data)))
                self.assertEqual(await p.evaluate(self.query),expected)
        for content in (b"not json",b'{"result":{},"result":{}}',b"x"*8193):
            p=PDP(self.cat.revision,transport=httpx.MockTransport(lambda r:httpx.Response(200,content=content)))
            self.assertEqual(await p.evaluate(self.query),(False,"pdp_invalid_response"))
        for status in (301,403,500,503):
            p=PDP(self.cat.revision,transport=httpx.MockTransport(lambda r:httpx.Response(status)))
            self.assertEqual(await p.evaluate(self.query),(False,"pdp_unavailable"))
        def unavailable(r):raise httpx.ConnectError("test")
        self.assertEqual(await PDP(self.cat.revision,transport=httpx.MockTransport(unavailable)).evaluate(self.query),(False,"pdp_unavailable"))
        def timeout(r):raise httpx.ReadTimeout("test")
        self.assertEqual(await PDP(self.cat.revision,transport=httpx.MockTransport(timeout)).evaluate(self.query),(False,"pdp_unavailable"))
    async def test_no_dispatch_on_deny_or_invalid(self):
        # Actual dispatcher + simulated ASGI backends, mock PDP transport only.
        calls=[]
        class Counting(BackendTransport):
            async def handle_async_request(self,req):
                calls.append(req);return await super().handle_async_request(req)
        principal=next(p for p in self.directory.principals if p.client_id=="p10-agent")
        ident=IDENTITY.set(EdgeIdentity(client_identity=CLIENT,client_serial="AB",client_cert_sha256="a"*64,gateway_request_id="b"*32))
        tok=OAUTH.set(principal)
        def policy(r):
            inp=json.loads(r.content)["input"]
            allow=inp["resource"]["kingdom"]=="falcon"
            return httpx.Response(200,json={"result":{"allow":allow,"revision":self.cat.revision,"request_id":inp["request_id"]}})
        try:
            d=PolicyDispatcher(PDP(self.cat.revision,transport=httpx.MockTransport(policy)),transport=Counting())
            with contextlib.redirect_stdout(io.StringIO()) as out:
                allow=await d.call("get_kingdom_status",{"kingdom":"falcon"})
                self.assertEqual(allow.kingdom,"falcon")
                for args,code in [({"kingdom":"lindworm"},"POLICY_DENIED"),({"kingdom":"falcon","role":"admin"},"INVALID_ARGUMENTS")]:
                    with self.assertRaises(DispatchError) as exc:await d.call("get_kingdom_status",args)
                    self.assertEqual(exc.exception.code,code)
                for bad in (httpx.MockTransport(lambda r:httpx.Response(200,json={"result":{"allow":"true"}})),httpx.MockTransport(lambda r:httpx.Response(503))):
                    d.pdp=PDP(self.cat.revision,transport=bad)
                    with self.assertRaises(DispatchError) as exc:await d.call("get_kingdom_status",{"kingdom":"falcon"})
                    self.assertEqual(exc.exception.code,"POLICY_UNAVAILABLE")
            rows=[json.loads(x) for x in out.getvalue().splitlines()]
            self.assertEqual(len(calls),1)
            self.assertEqual(len([x for x in rows if x["event"]=="policy_dispatch"]),1)
            self.assertEqual(len([x for x in rows if x["event"]=="policy_receipt"]),1)
            self.assertEqual(len([x for x in rows if x["event"]=="policy_decision"]),5)
        finally:OAUTH.reset(tok);IDENTITY.reset(ident)
    def test_manifests(self):
        with TemporaryDirectory() as tmp:
            _,_,c,_=fixture(tmp)
            # Rendering only; live guard requires distinct leaves, keys and SANs.
            c.update({"other-client":c["other-peer"],"keycloak":c["mcp-server"],"opa":c["gateway"],"pdp-client":c["upstream-client"]})
            g1=SimpleNamespace(dns=SimpleNamespace(mode="pod-selector",namespace="kube-system",labels={"k8s-app":"kube-dns"}))
            g2=SimpleNamespace(image="test/mcp@sha256:"+"a"*64);g4=SimpleNamespace(image="test/nginx@sha256:"+"b"*64)
            cfg=Gate07Settings(run_id="0123456789",opa_image="test/opa@sha256:"+"c"*64);prior=OauthSettings(run_id="9876543210",keycloak_image="test/kc@sha256:"+"d"*64)
            m=objects(cfg,g1,g2,g4,prior,c,self.directory)
            nginx=m["00-config.json"][0]["data"]["nginx.conf"]
            self.assertIn("X-P10-Client-Identity $p10_client_identity;",nginx);self.assertIn("X-P10-Client-Cert-SHA256 $p10_client_hash;",nginx)
            self.assertIn(OTHER+"|"+serial_hex(c["other-client"]),nginx)
            self.assertNotIn("PRIVATE KEY",json.dumps(m))
            self.assertIn("--authentication=tls",json.dumps(m["03-opa.json"]))
            self.assertIn("--authorization=basic",json.dumps(m["03-opa.json"]))
            self.assertEqual([len(x) for x in policies(cfg,g1,prior)],[2,3])
            self.assertEqual(m["02-keycloak.json"][0]["spec"]["selector"]["matchLabels"]["p10-gate06-role"],"issuer")
            self.assertEqual(m["02-keycloak.json"][0]["spec"]["template"]["spec"]["volumes"][1]["secret"]["secretName"],"p10-gate06-realm")
            for g in m.values():
                for x in g:
                    if x["kind"]=="Service":self.assertEqual(x["spec"]["type"],"ClusterIP")
                    if x["kind"]=="ConfigMap":self.assertTrue(x["immutable"])
            for x in m["06-probe-policy.json"]:
                self.assertNotIn("p10-gate06-run",json.dumps(x))
            self.assertEqual(m["fault-malformed.json"][0]["spec"]["template"]["spec"]["volumes"][0]["configMap"]["name"],"p10-gate07-malformed")
if __name__=="__main__":unittest.main()
