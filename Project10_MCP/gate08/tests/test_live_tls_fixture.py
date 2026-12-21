"""Actual local TLS and MCP SDK with signed fixture tokens/CRL. NGINX, Bao and OPA are NOT live."""
import asyncio,contextlib,io,json,socket,threading,time,unittest,uuid,sys
from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import timedelta
from unittest.mock import patch
from urllib.parse import quote_from_bytes
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
BASE=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(BASE/n) for n in ("gate08/scripts","gate07/scripts","gate06/tests","gate06/scripts","gate05/tests","gate05/scripts","gate04/tests","gate04/scripts","gate02/src")]
from test_gate06 import jwt_fixture
from test_gate05 import BackendTransport
from test_gate04 import create_cert
from test_rotation import leaf,crl_bytes
from upstream_contracts import *
from rotation_contracts import digest_spki,bao_context
from rotator import new_key_csr
from rotation_mcp import build_server,PolicyDispatcher
from policy_contracts import PDP,PolicyInput
from gate07_common import catalog
from gateway_probe import tls_context
def fixture(tmp):
    p=Path(tmp);key=lambda:ec.generate_private_key(ec.SECP384R1())
    rk=key();root=create_cert(rk,ROOT_CN,name(ROOT_CN),rk,True,1)
    ck=key();ca=create_cert(ck,CLIENT_CA_CN,root.subject,rk,True,0)
    ik=key();infra=create_cert(ik,INFRA_CA_CN,root.subject,rk,True,0)
    for n,c in (("root",root),("client_ca",ca),("infra_ca",infra)):(p/(n+".crt")).write_bytes(pem(c))
    (p/"upstream-trust.crt").write_bytes(pem(infra)+pem(root))
    for slug,cn,eku in (("mcp-server",MCP_HOST,ExtendedKeyUsageOID.SERVER_AUTH),("upstream-client",UPSTREAM,ExtendedKeyUsageOID.CLIENT_AUTH)):
        k=key();c=create_cert(k,cn,infra.subject,ik,eku=eku)
        (p/(slug+".crt")).write_bytes(pem(c));(p/(slug+"-chain.crt")).write_bytes(pem(c)+pem(infra))
        (p/(slug+".key")).write_bytes(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    return p,ca,ck
class TLSFixture(unittest.TestCase):
    def test_real_native_tls_rotation_and_revocation(self):
        _,directory,_,verifier,token=jwt_fixture();cat=catalog(directory)
        def pdp(r):
            q=PolicyInput.model_validate(json.loads(r.content)["input"])
            allowed=any(g.client_id==q.principal.client_id and g.tool==q.tool and g.resource==q.resource for g in cat.grants)
            return httpx.Response(200,json={"result":{"allow":allowed,"revision":cat.revision,"request_id":q.request_id}})
        with TemporaryDirectory() as tmp:
            p,ca,ck=fixture(tmp);k0,_=new_key_csr(CLIENT);c0=leaf(k0.public_key(),CLIENT,ca,ck)
            k1,_=new_key_csr(CLIENT);c1=leaf(k1.public_key(),CLIENT,ca,ck)
            self.assertNotEqual(digest_spki(c0),digest_spki(c1))
            state={"crl":crl_bytes(ca,ck)}
            def crl(r):
                if state["crl"] is None:raise httpx.ConnectError("fixture outage")
                return httpx.Response(200,content=state["crl"])
            out=io.StringIO();sock=socket.socket();sock.bind(("127.0.0.1",0));sock.listen();port=sock.getsockname()[1]
            with contextlib.redirect_stdout(out):
                server=build_server(p,p/"mcp-server-chain.crt",p/"mcp-server.key",p/"upstream-trust.crt",
                    port=port,host="127.0.0.1",dispatcher=PolicyDispatcher(PDP(cat.revision,transport=httpx.MockTransport(pdp)),transport=BackendTransport()),
                    verifier=verifier,crl_context=bao_context(p/"root.crt"),transport=httpx.MockTransport(crl))
                th=threading.Thread(target=lambda:server.run(sockets=[sock]),daemon=True);th.start()
                try:
                    for _ in range(100):
                        if server.started:break
                        time.sleep(.04)
                    self.assertTrue(server.started)
                    original=socket.getaddrinfo
                    def resolve(host,*a,**kw):return original("127.0.0.1" if host in (MCP_HOST,MCP_HOST.encode()) else host,*a,**kw)
                    url="https://"+MCP_HOST+":"+str(port)+"/mcp";ctx=tls_context(p/"root.crt",p/"upstream-client-chain.crt",p/"upstream-client.key")
                    def headers(c):
                        return {"Host":MCP_HOST+":8443","Authorization":"Bearer "+token(),"X-P10-Client-Identity":CLIENT,
                             "X-P10-Client-Serial":serial_hex(c),"X-P10-Client-Certificate":quote_from_bytes(pem(c),safe=""),"X-P10-Gateway-Request-ID":uuid.uuid4().hex}
                    async def use(c):
                        async def add_id(r):r.headers["X-P10-Gateway-Request-ID"]=uuid.uuid4().hex
                        async with httpx.AsyncClient(verify=ctx,headers=headers(c),event_hooks={"request":[add_id]},trust_env=False,timeout=8,limits=httpx.Limits(max_keepalive_connections=0)) as cli:
                            async with streamable_http_client(url,http_client=cli,terminate_on_close=False) as (read,write,sid):
                                async with ClientSession(read,write,read_timeout_seconds=timedelta(seconds=8)) as s:
                                    await s.initialize()
                                    r=await s.call_tool("get_kingdom_status",{"kingdom":"falcon"});self.assertFalse(r.isError)
                                    r=await s.call_tool("get_kingdom_status",{"kingdom":"lindworm"});self.assertTrue(r.isError)
                    with patch("socket.getaddrinfo",side_effect=resolve):
                        asyncio.run(use(c0));asyncio.run(use(c1))
                        state["crl"]=crl_bytes(ca,ck,c0.serial_number)
                        body={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_kingdom_status","arguments":{"kingdom":"falcon"}}}
                        with httpx.Client(verify=ctx,trust_env=False,timeout=8) as cli:
                            r=cli.post(url,headers=headers(c0),json=body)
                            self.assertEqual((r.status_code,r.json()),(403,{"error":"certificate_revoked"}))
                            state["crl"]=None
                            r=cli.post(url,headers=headers(c1),json=body)
                            self.assertEqual((r.status_code,r.json()),(503,{"error":"revocation_status_unavailable"}))
                        state["crl"]=crl_bytes(ca,ck,c0.serial_number);asyncio.run(use(c1))
                finally:server.should_exit=True;th.join(8);sock.close()
            rows=[]
            for line in out.getvalue().splitlines():
                try:rows.append(json.loads(line))
                except ValueError:pass
            self.assertEqual(len([r for r in rows if r["event"]=="tool_dispatch"]),3)
            self.assertEqual({r["spki_sha256"] for r in rows if r["event"]=="edge_certificate_verified"},{digest_spki(c0),digest_spki(c1)})
            self.assertEqual({r["reason"] for r in rows if r["event"]=="edge_certificate_reject"},{"certificate_revoked","revocation_status_unavailable"})
