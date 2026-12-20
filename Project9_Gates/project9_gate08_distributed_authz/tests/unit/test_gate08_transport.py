"""Exercise actual HTTPX adapters with local transport simulation, not deployed fixtures."""
import asyncio, json, sys, unittest, ssl,tempfile,hashlib
from pathlib import Path
from uuid import uuid4
import httpx
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"apps/pep"))
from gate08.transport import HttpPolicy,HttpBackend,TransportConfig,ENVELOPE,client
from gate08.live_probe import cases
from pep.config import Settings,routes_path
from pep.routing import load_routes,METHODS
from pep.schemas import Identity,ContractError
from pep.enforcement import enforce
REV="sha256:"+"a"*64
CONFIG=TransportConfig("cluster.local",REV,"b"*64)
ROUTES=load_routes(routes_path())
TOKEN="t"*43
def jsonresp(x,status=200):return httpx.Response(status,json=x)
def receipt(route,trace):
    return {"schema_version":"1","event_id":str(uuid4()),"trace_id":trace,"timestamp":"2026-12-19T12:00:00Z",
        "source":"backend","event_type":"backend_execution","resource":route.resource,"operation":route.operation,
        "backend_instance":str(uuid4()),"execution_outcome":"success","simulated":route.operation in ("write","restart","delete"),"effect":"none"}

class TransportTests(unittest.IsolatedAsyncioTestCase):
    async def invoke(self,reply,*,backend_reply=None,expected=200,timeout=None):
        trace=str(uuid4()); route=ROUTES["POST","/falcon/write"]; events=[]; pcalls=[]; bcalls=[]
        async def policy(req):
            pcalls.append(req)
            self.assertEqual(str(req.url),CONFIG.opa_url+ENVELOPE);self.assertEqual(req.method,"POST")
            self.assertEqual(req.headers["authorization"],"Bearer "+TOKEN)
            self.assertEqual(json.loads(req.content)["input"]["trace_id"],trace)
            if callable(reply):return await reply(req,trace)
            return reply
        async def backend(req):
            bcalls.append(req);self.assertEqual(str(req.url),"http://falcon-service.falcon.svc.cluster.local:12000/write")
            self.assertEqual(req.method,"POST");self.assertEqual(req.headers["x-trace-id"],trace)
            self.assertNotIn("authorization",req.headers)
            if backend_reply:return await backend_reply(req,trace,route)
            return jsonresp(receipt(route,trace))
        async with httpx.AsyncClient(transport=httpx.MockTransport(policy),follow_redirects=False) as pc,httpx.AsyncClient(transport=httpx.MockTransport(backend),follow_redirects=False) as bc:
            out=await enforce(route,Identity(principal="chewbacca",consumer_id=str(uuid4())),trace,Settings(REV,policy_timeout=timeout or 2,backend_timeout=timeout or 3),HttpPolicy(pc,CONFIG,TOKEN),HttpBackend(bc,CONFIG.domain,ROUTES),events.append)
        self.assertEqual(out.status,expected);self.assertEqual(len(pcalls),1)
        self.assertEqual(len(bcalls),int(expected in (200,502,504)))
        return events
    async def test_explicit_allow(self):
        async def good(_,t):return jsonresp({"result":{"allow":True,"trace_id":t,"revision":REV}})
        events=await self.invoke(good);self.assertEqual([e.event_type for e in events],["authorization_decision","execution_outcome"])
    async def test_explicit_deny(self):
        async def deny(_,t):return jsonresp({"result":{"allow":False,"trace_id":t,"revision":REV}})
        await self.invoke(deny,expected=403)
    async def test_malformed_decisions(self):
        variants=[{},{"result":True},{"result":{"allow":"true","revision":REV}},{"result":{"allow":1,"revision":REV}},{"error":"unauthorized"}]
        for val in variants:
            with self.subTest(val=val):await self.invoke(jsonresp(val),expected=503)
        await self.invoke(httpx.Response(200,headers={"Content-Type":"application/json"},content=b'{"result":{},"result":{}}'),expected=503)
        await self.invoke(httpx.Response(200,headers={"Content-Type":"application/json"},content=b"x"*8193),expected=503)
        await self.invoke(httpx.Response(200,content=b"{}"),expected=503)
    async def test_wrong_revision_and_replayed_trace(self):
        for rev,use_trace in [("sha256:"+"c"*64,True),(REV,False)]:
            async def wrong(_,t):return jsonresp({"result":{"allow":True,"trace_id":t if use_trace else str(uuid4()),"revision":rev}})
            await self.invoke(wrong,expected=503)
    async def test_http_errors_and_redirect(self):
        for status in (301,401,403,500,503):
            await self.invoke(httpx.Response(status,headers={"Location":"https://invalid.example"}),expected=503)
    async def test_timeout_and_transport_error(self):
        async def slow(_,t):await asyncio.sleep(.2);return jsonresp({"result":{"allow":True,"trace_id":t,"revision":REV}})
        async def unreachable(req,t):raise httpx.ConnectError("local test",request=req)
        await self.invoke(slow,expected=503,timeout=.03)
        await self.invoke(unreachable,expected=503)
    async def test_backend_receipt_and_timeout_no_retry(self):
        async def good(_,t):return jsonresp({"result":{"allow":True,"trace_id":t,"revision":REV}})
        async def wrong(_,t,r):return jsonresp(receipt(r,str(uuid4())))
        async def slow(_,t,r):await asyncio.sleep(.2);return jsonresp(receipt(r,t))
        self.assertEqual((await self.invoke(good,backend_reply=wrong,expected=502))[-1].execution_outcome,"unknown")
        self.assertEqual((await self.invoke(good,backend_reply=slow,expected=504,timeout=.03))[-1].execution_outcome,"unknown")
    async def test_fixed_destination(self):
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda _:self.fail("unapproved destination dispatched"))) as c:
            altered=ROUTES["GET","/falcon/read"].model_copy(update={"backend_path":"/admin"})
            with self.assertRaises(ContractError):await HttpBackend(c,CONFIG.domain,ROUTES).execute(altered,str(uuid4()))
    def test_independent_matrix(self):
        self.assertEqual(len(cases("baseline")),40);self.assertEqual(sum(row[3]==200 for row in cases("baseline")),18)
        self.assertEqual([x[3] for x in cases("outage")],[503]*4);self.assertEqual([x[3] for x in cases("recovery")],[200]*4)
    def test_ca_rejects_unapproved_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/"ca.crt").write_text("bad");(p/"token").write_text(TOKEN)
            with self.assertRaises(ValueError):TransportConfig("cluster.local",REV,"b"*64,p).credential()
    async def test_client_no_environment_proxy_or_redirect(self):
        async with client() as c:
            self.assertFalse(c.trust_env);self.assertFalse(c.follow_redirects)
    async def test_real_loopback_tls_hostname_and_untrusted_ca(self):
        import subprocess, threading
        from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
        from gate08.transport import bounded
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                body=b'{"ok":true}'
                self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
        with tempfile.TemporaryDirectory() as d:
            cert=Path(d)/"cert.pem";key=Path(d)/"key.pem"
            proc=subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost","-keyout",str(key),"-out",str(cert)],capture_output=True,timeout=15)
            self.assertEqual(proc.returncode,0,"OpenSSL local test certificate generation failed")
            srv=ThreadingHTTPServer(("127.0.0.1",0),Handler)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key);srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
            th=threading.Thread(target=srv.serve_forever,daemon=True);th.start()
            try:
                trusted=ssl.create_default_context(cafile=str(cert))
                async with client(verify=trusted) as c:
                    self.assertEqual(await bounded(c,"GET",f"https://localhost:{srv.server_port}"),(200,b'{"ok":true}'))
                    with self.assertRaises(httpx.ConnectError):await bounded(c,"GET",f"https://127.0.0.1:{srv.server_port}")
                async with client() as c:
                    with self.assertRaises(httpx.ConnectError):await bounded(c,"GET",f"https://localhost:{srv.server_port}")
            finally:srv.shutdown();srv.server_close();th.join(2)
