"""Local TLS handshake/identity enforcement and deterministic evidence cases."""
import asyncio, hashlib, http.client, pathlib, ssl, socket, sys, tempfile, threading, time, unittest
from uuid import uuid4
ROOT=pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate09-gateway-integration"))
sys.path.insert(0,str(ROOT/"apps/pep"))
sys.path.insert(0,str(ROOT/"tests/integration"))
from certificates import generate,verify
from gate09.runtime import tls_config,KongMTLSIdentity
from fastapi import FastAPI,Request
from fastapi.responses import JSONResponse
from pep.routing import RequestRejected
from pep.telemetry import make_event
from pep.schemas import BackendReceipt
from gate09_edge_probe import cases,TunnelHTTPS
from common9 import module,g1
v=module("gate09_validate_test",ROOT/"gates/gate09-gateway-integration/validate.py")
import uvicorn

class TLSIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.folder=pathlib.Path(cls.temp.name)/"tls";cls.host="pep-service.ops.svc.cluster.local"
        cls.hashes=generate(cls.folder,cls.host)
        (cls.folder/"tls.crt").write_bytes((cls.folder/"server.crt").read_bytes())
        (cls.folder/"tls.key").write_bytes((cls.folder/"server.key").read_bytes())
        app=FastAPI()
        @app.get("/")
        async def route(request:Request):
            try:return {"principal":(await KongMTLSIdentity().resolve(request)).principal}
            except RequestRejected as exc:return JSONResponse({"error":exc.code},status_code=exc.status)
        cls.sock=socket.socket();cls.sock.bind(("127.0.0.1",0));cls.sock.listen();cls.port=cls.sock.getsockname()[1]
        config=tls_config(app,cls.folder,cls.port,"127.0.0.1",cls.hashes["client_ca_sha256"])
        cls.server=uvicorn.Server(config)
        cls.thread=threading.Thread(target=lambda:cls.server.run(sockets=[cls.sock]),daemon=True);cls.thread.start()
        deadline=time.monotonic()+8
        while not cls.server.started and time.monotonic()<deadline:time.sleep(.05)
        if not cls.server.started:raise RuntimeError("Local mTLS server failed to start")
    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit=True;cls.thread.join(8);cls.sock.close();cls.temp.cleanup()
    def request(self,kind="client",user="hk-47",host=None,duplicate=False):
        ctx=ssl.create_default_context(cafile=str(self.folder/"server-ca.crt"))
        if kind:ctx.load_cert_chain(str(self.folder/(kind+".crt")),str(self.folder/(kind+".key")))
        c=TunnelHTTPS(host or self.host,self.port,timeout=4,context=ctx)
        try:
            c.putrequest("GET","/");c.putheader("X-Consumer-Username",user);c.putheader("X-Consumer-ID",str(uuid4()))
            if duplicate:c.putheader("X-Consumer-Username","chewbacca")
            c.endheaders();response=c.getresponse();return response.status,response.read()
        finally:c.close()
    def test_trusted_client(self):
        self.assertEqual(self.request()[0],200)
    def test_no_client_cert(self):
        with self.assertRaises((ssl.SSLError,http.client.RemoteDisconnected,ConnectionResetError,BrokenPipeError)):self.request(kind=None)
    def test_wrong_client_cert(self):
        with self.assertRaises((ssl.SSLError,http.client.RemoteDisconnected,ConnectionResetError,BrokenPipeError)):self.request(kind="server")
    def test_wrong_hostname(self):
        with self.assertRaises(ssl.SSLCertVerificationError):self.request(host="wrong.invalid")
    def test_duplicate_identity(self):
        self.assertEqual(self.request(duplicate=True)[0],401)
    def test_unknown_identity(self):
        self.assertEqual(self.request(user="unknown")[0],401)
    def test_bad_ca_hash(self):
        with self.assertRaises(ValueError):tls_config(FastAPI(),self.folder,self.port,"127.0.0.1","0"*64)

class Evidence(unittest.TestCase):
    def test_fixed_matrix(self):
        self.assertEqual(len(cases()),58);self.assertEqual(len(cases(True)),60)
        self.assertEqual(sum(x[-2]==200 for x in cases()),18)
        self.assertEqual(len({x[0] for x in cases(True)}),60)
    def sample(self):
        t,b,event=str(uuid4()),str(uuid4()),str(uuid4()); rev="sha256:"+"1"*64
        row={"trace_id":t,"status":200,"principal":"hk-47","resource":"falcon","operation":"read","backend_event_id":event,"backend_instance":b}
        kw=dict(principal="hk-47",resource="falcon",operation="read",policy_revision=rev)
        es=[make_event(t,"authorization_decision","explicit_allow",decision="allow",**kw),make_event(t,"execution_outcome","backend_success",backend_event_id=event,http_status=200,execution_outcome="success",**kw)]
        rec=BackendReceipt(schema_version="1",event_id=event,trace_id=t,timestamp="2026-01-01T00:00:00Z",source="backend",event_type="backend_execution",resource="falcon",operation="read",backend_instance=b,execution_outcome="success",simulated=False,effect="none")
        return [row],es,[rec],{"falcon":{"uid":b}},rev
    def test_correlate(self):
        self.assertEqual(v.correlate(*self.sample()),1)
    def test_missing_receipt(self):
        rows,es,_,bs,rev=self.sample()
        with self.assertRaises(g1.CheckError):v.correlate(rows,es,[],bs,rev)
    def test_wrong_principal(self):
        rows,es,rs,bs,rev=self.sample();es[0]=es[0].model_copy(update={"principal":"chewbacca"})
        with self.assertRaises(g1.CheckError):v.correlate(rows,es,rs,bs,rev)
    def test_no_unmatched_dispatch(self):
        rows,es,rs,bs,rev=self.sample()
        with self.assertRaises(g1.CheckError):v.correlate(rows,es,rs+rs,bs,rev)
    def test_log_truncation(self):
        with self.assertRaises(g1.CheckError):v.delta({"a":1},{})

if __name__=="__main__":unittest.main()
