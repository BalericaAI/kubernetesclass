import asyncio,contextlib,io,json,socket,threading,time,unittest,uuid,sys
from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import timedelta
from unittest.mock import patch
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
BASE=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(BASE/"gate07/scripts"),str(BASE/"gate06/tests"),str(BASE/"gate06/scripts"),str(BASE/"gate05/tests"),str(BASE/"gate05/scripts"),str(BASE/"gate04/tests"),str(BASE/"gate04/scripts"),str(BASE/"gate02/src")]
from test_gate06 import jwt_fixture
from test_gate05 import BackendTransport
from test_gate04 import create_cert
from upstream_contracts import *
from oauth_contracts import OTHER
from policy_mcp import build_server,PolicyDispatcher
from policy_contracts import PDP,PolicyInput
from gate07_common import catalog
from gateway_probe import tls_context
def fixture(tmp):
    p=Path(tmp);key=lambda:ec.generate_private_key(ec.SECP384R1())
    rk=key();r=create_cert(rk,ROOT_CN,name(ROOT_CN),rk,True,1)
    ck=key();ca=create_cert(ck,CLIENT_CA_CN,r.subject,rk,True,0)
    ik=key();infra=create_cert(ik,INFRA_CA_CN,r.subject,rk,True,0)
    for n,c in (("root",r),("client_ca",ca),("infra_ca",infra)):(p/(n+".crt")).write_bytes(pem(c))
    (p/"upstream-trust.crt").write_bytes(pem(infra)+pem(r));out={}
    for slug,cn,issuer,signer,eku in (("client",CLIENT,ca,ck,ExtendedKeyUsageOID.CLIENT_AUTH),("other-client",OTHER,ca,ck,ExtendedKeyUsageOID.CLIENT_AUTH),
          ("mcp-server",MCP_HOST,infra,ik,ExtendedKeyUsageOID.SERVER_AUTH),("upstream-client",UPSTREAM,infra,ik,ExtendedKeyUsageOID.CLIENT_AUTH)):
        k=key();c=create_cert(k,cn,issuer.subject,signer,eku=eku);out[slug]=c
        (p/(slug+".crt")).write_bytes(pem(c));(p/(slug+"-chain.crt")).write_bytes(pem(c)+pem(issuer))
        (p/(slug+".key")).write_bytes(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    return p,out
class SDKTest(unittest.TestCase):
    def test_actual_tls_signed_oauth_mcp_with_mock_pdp(self):
        _,directory,_,verifier,token=jwt_fixture();cat=catalog(directory)
        def pdp(r):
            q=PolicyInput.model_validate(json.loads(r.content)["input"])
            allowed=any(g.client_id==q.principal.client_id and g.tool==q.tool and g.resource==q.resource for g in cat.grants)
            return httpx.Response(200,json={"result":{"allow":allowed,"revision":cat.revision,"request_id":q.request_id}})
        with TemporaryDirectory() as tmp:
            p,c=fixture(tmp);out=io.StringIO()
            sock=socket.socket();sock.bind(("127.0.0.1",0));sock.listen();port=sock.getsockname()[1]
            with contextlib.redirect_stdout(out):
                server=build_server(p,p/"mcp-server-chain.crt",p/"mcp-server.key",p/"upstream-trust.crt",
                    port=port,host="127.0.0.1",dispatcher=PolicyDispatcher(PDP(cat.revision,transport=httpx.MockTransport(pdp)),transport=BackendTransport()),verifier=verifier)
                th=threading.Thread(target=lambda:server.run(sockets=[sock]),daemon=True);th.start()
                try:
                    for _ in range(100):
                        if server.started:break
                        time.sleep(.04)
                    self.assertTrue(server.started)
                    original=socket.getaddrinfo
                    def resolve(host,*a,**kw):return original("127.0.0.1" if host in (MCP_HOST,MCP_HOST.encode()) else host,*a,**kw)
                    url="https://"+MCP_HOST+":"+str(port)+"/mcp"
                    ctx=tls_context(p/"root.crt",p/"upstream-client-chain.crt",p/"upstream-client.key")
                    async def call(actor,slug,san,kingdom,other):
                        hdr={"Host":MCP_HOST+":8443","Authorization":"Bearer "+token(actor),"X-P10-Client-Identity":san,
                            "X-P10-Client-Serial":serial_hex(c[slug]),"X-P10-Client-Cert-SHA256":fingerprint(c[slug])}
                        async def add_id(req):req.headers["X-P10-Gateway-Request-ID"]=uuid.uuid4().hex
                        async with httpx.AsyncClient(verify=ctx,headers=hdr,event_hooks={"request":[add_id]},trust_env=False,timeout=8,limits=httpx.Limits(max_keepalive_connections=0)) as cli:
                            async with streamable_http_client(url,http_client=cli,terminate_on_close=False) as (read,write,sid):
                                async with ClientSession(read,write,read_timeout_seconds=timedelta(seconds=8)) as s:
                                    self.assertEqual((await s.initialize()).protocolVersion,PROTOCOL)
                                    self.assertEqual(len((await s.list_tools()).tools),5)
                                    a=await s.call_tool("get_kingdom_status",{"kingdom":kingdom});self.assertFalse(a.isError)
                                    b=await s.call_tool("get_kingdom_status",{"kingdom":other});self.assertTrue(b.isError)
                                    self.assertTrue(b.content[0].text.startswith("POLICY_DENIED;"))
                    with patch("socket.getaddrinfo",side_effect=resolve):
                        asyncio.run(asyncio.wait_for(call("p10-agent","client",CLIENT,"falcon","lindworm"),timeout=20))
                        asyncio.run(asyncio.wait_for(call("p10-other","other-client",OTHER,"lindworm","falcon"),timeout=20))
                finally:
                    server.should_exit=True;th.join(8);sock.close()
            rows=[]
            for line in out.getvalue().splitlines():
                try:rows.append(json.loads(line))
                except ValueError:pass
            self.assertEqual(len([x for x in rows if x.get("event")=="policy_dispatch"]),2)
            self.assertEqual(len([x for x in rows if x.get("event")=="policy_decision"]),4)
