import asyncio,contextlib,io,json,socket,ssl,sys,threading,time,unittest,uuid
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from datetime import timedelta
from unittest.mock import patch
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
BASE=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(BASE/"gate05/scripts"),str(BASE/"gate04/tests"),str(BASE/"gate02/src"),str(BASE/"gate04/scripts")]
from test_gate04 import create_cert
from upstream_contracts import *
from gate05_common import objects,policies,SECRETS
from trusted_mcp import build_server,TrustedDispatcher
from upstream_probe import direct_request,approved_direct
from gateway_probe import tls_context
from p10_mcp.backend import build_backend
from p10_mcp.contracts import parse_receipt
from validate_gate05 import correlate

def fixture(d):
    d=Path(d);pub=d/"public";leaves=d/"leaves";pub.mkdir();leaves.mkdir()
    key=lambda:ec.generate_private_key(ec.SECP384R1())
    rk=key();r=create_cert(rk,ROOT_CN,name(ROOT_CN),rk,True,1)
    ck=key();c=create_cert(ck,CLIENT_CA_CN,r.subject,rk,True,0)
    ik=key();i=create_cert(ik,INFRA_CA_CN,r.subject,rk,True,0)
    for n,crt in (("root.crt",r),("pki-client.crt",c),("pki-infra.crt",i)):(pub/n).write_bytes(pem(crt))
    for slug,(cn,ca,eku) in PROFILE.items():
        issuer,signer=(i,ik) if ca=="infra_ca" else (c,ck)
        k=key();crt=create_cert(k,cn,issuer.subject,signer,eku=eku)
        (leaves/(slug+".crt")).write_bytes(pem(crt));(leaves/(slug+"-chain.crt")).write_bytes(pem(crt)+pem(issuer))
        (leaves/(slug+".key")).write_bytes(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    prev={"facts":{"public_root_sha256":fingerprint(r),"issuing_ca_sha256":{"pki-client":fingerprint(c),"pki-infra":fingerprint(i)}}}
    certs=load_inputs(pub,leaves,prev,min_remaining=720)
    for n,data in public_data(certs).items():(pub/n).write_text(data)
    (pub/"upstream-trust.crt").write_bytes(pem(i)+pem(r))
    return pub,leaves,certs,prev

class BackendTransport(httpx.AsyncBaseTransport):
    def __init__(self):self.transports={k:httpx.ASGITransport(app=build_backend(k)) for k in ("falcon","lindworm")}
    async def handle_async_request(self,req):
        return await self.transports[req.url.host.split(".")[0]].handle_async_request(req)
    async def aclose(self):pass

class Gate05Tests(unittest.TestCase):
    def test_manifests_and_cert_binding(self):
        with TemporaryDirectory() as d:
            p,f,c,prev=fixture(d)
            g1=SimpleNamespace(dns=SimpleNamespace(mode="pod-selector",namespace="kube-system",labels={"k8s-app":"kube-dns"}))
            g2=SimpleNamespace(image="example/mcp@sha256:"+"a"*64)
            g4=SimpleNamespace(image="example/nginx@sha256:"+"b"*64)
            cfg=Gate05Settings(run_id="0123456789")
            manifest=objects(cfg,g1,g2,g4,c)
            nginx=manifest["00-config.json"][0]["data"]["nginx.conf"]
            for directive in ("proxy_ssl_verify on;","proxy_ssl_server_name on;","proxy_ssl_name "+MCP_HOST+";",
                "proxy_ssl_protocols TLSv1.3;","proxy_ssl_session_reuse off;","proxy_pass_request_headers off;",
                "proxy_pass https://"+MCP_HOST+":8443/mcp;","proxy_next_upstream off;"):
                self.assertIn(directive,nginx)
            self.assertNotIn("http://",nginx)
            self.assertNotIn("PRIVATE KEY",json.dumps(manifest))
            self.assertNotIn(SECRETS["upstream-client"][1],json.dumps(manifest["07-direct.json"]))
            self.assertEqual(manifest["02-mcp.json"][1]["spec"]["ports"][0]["port"],8443)
            self.assertEqual(len(policies(cfg,g1)),6)
            self.assertNotIn("8080",json.dumps(policies(cfg,g1)))
            (f/"other-peer.key").write_bytes((f/"upstream-client.key").read_bytes())
            with self.assertRaises(ValueError):load_inputs(p,f,prev)
    def test_real_tls_and_sdk(self):
        with TemporaryDirectory() as d:
            p,f,c,prev=fixture(d);out=io.StringIO()
            sock=socket.socket();sock.bind(("127.0.0.1",0));sock.listen()
            port=sock.getsockname()[1]
            server=build_server(p,f/"mcp-server-chain.crt",f/"mcp-server.key",p/"upstream-trust.crt",
                                port=port,host="127.0.0.1",dispatcher=TrustedDispatcher(transport=BackendTransport()))
            t=threading.Thread(target=lambda:server.run(sockets=[sock]),daemon=True)
            with contextlib.redirect_stdout(out):
                t.start()
                try:
                    for _ in range(100):
                        if server.started:break
                        time.sleep(.04)
                    self.assertTrue(server.started)
                    def ctx(slug=None):return tls_context(p/"root.crt",f/(slug+"-chain.crt") if slug else None,f/(slug+".key") if slug else None)
                    sha=fingerprint(c["mcp-server"])
                    for case,slug,sni in (("no-cert",None,MCP_HOST),("ai-cert","client",MCP_HOST),
                            ("same-profile-not-enrolled","other-peer",MCP_HOST),("wrong-sni","other-peer","wrong.invalid")):
                        r=direct_request(ctx(slug),sha,host="127.0.0.1",port=port,sni=sni)
                        self.assertTrue(approved_direct(case,r,sha),(case,r))
                    r=direct_request(ctx("upstream-client"),sha,host="127.0.0.1",port=port)
                    self.assertEqual(r["status"],403,r)
                    headers={"Host":MCP_HOST+":8443","X-P10-Client-Identity":CLIENT,
                             "X-P10-Client-Serial":serial_hex(c["client"]),"X-P10-Client-Cert-SHA256":fingerprint(c["client"])}
                    seen={}
                    async def add_id(req):
                        gid=uuid.uuid4().hex;req.headers["X-P10-Gateway-Request-ID"]=gid
                        try:body=json.loads(req.content)
                        except (ValueError,httpx.RequestNotRead):return
                        if isinstance(body,dict) and body.get("method")=="tools/call":seen[body["params"]["arguments"]["kingdom"]]=gid
                    async def use_sdk():
                        async with httpx.AsyncClient(verify=ctx("upstream-client"),trust_env=False,headers=headers,
                                event_hooks={"request":[add_id]},limits=httpx.Limits(max_keepalive_connections=0),timeout=8) as client:
                            async with streamable_http_client("https://"+MCP_HOST+":"+str(port)+"/mcp",http_client=client,terminate_on_close=False) as (read,write,sid):
                                async with ClientSession(read,write,read_timeout_seconds=timedelta(seconds=8)) as s:
                                    init=await s.initialize();self.assertEqual(init.protocolVersion,PROTOCOL)
                                    self.assertEqual(len((await s.list_tools()).tools),5)
                                    result=[]
                                    for k in ("falcon","lindworm"):
                                        r=await s.call_tool("get_kingdom_status",{"kingdom":k})
                                        self.assertFalse(r.isError,r);receipt=parse_receipt(r.structuredContent)
                                        self.assertEqual(receipt.kingdom,k);result.append((receipt.request_id,k))
                                    return result
                    original=socket.getaddrinfo
                    def resolve(host,*args,**kw):
                        return original("127.0.0.1" if host in (MCP_HOST,MCP_HOST.encode()) else host,*args,**kw)
                    with patch("socket.getaddrinfo",side_effect=resolve):
                        traces=asyncio.run(asyncio.wait_for(use_sdk(),timeout=30))
                finally:
                    server.should_exit=True;t.join(8);sock.close()
            events=[]
            for line in out.getvalue().splitlines():
                try:events.append(json.loads(line))
                except ValueError:pass
            for rid,k in traces:
                r=[x for x in events if x.get("event")=="trusted_tool_receipt" and x.get("receipt_id")==rid]
                self.assertEqual(len(r),1,(events,rid));self.assertEqual(r[0]["gateway_request_id"],seen[k])
                upstream=[x for x in events if x.get("event")=="upstream_request" and x.get("gateway_request_id")==seen[k]]
                self.assertEqual(len(upstream),1);self.assertEqual(upstream[0]["peer_sha256"],fingerprint(c["upstream-client"]))
            self.assertEqual(sum(x.get("event")=="upstream_reject" for x in events),3)
    def test_validator_rejects_forged_trace(self):
        with TemporaryDirectory() as d:
            p,f,c,prev=fixture(d)
            res={};gw=[];mcp=[{"event":"upstream_tls_policy","client_certificate_required":True,
                "tls_min":"TLSv1_3","tls_max":"TLSv1_3","server_name":MCP_HOST,
                "server_sha256":fingerprint(c["mcp-server"]),"approved_peer_sha256":fingerprint(c["upstream-client"])},
                {"event":"upstream_sni_reject","reason":"unrecognized_server_name"}]
            backends={"falcon":[],"lindworm":[]}
            for mode in ("exercise","after"):
                probe=uuid.uuid4().hex;ts=[]
                for k in backends:
                    gid=uuid.uuid4().hex;rid=str(uuid.uuid4());op="get_kingdom_status"
                    ts.append({"gateway_request_id":gid,"request_id":rid,"kingdom":k,"operation":op})
                    ident={"gateway_request_id":gid,"client_identity":CLIENT,"client_serial":serial_hex(c["client"]),
                           "client_cert_sha256":fingerprint(c["client"])}
                    gw.append({"event":"gateway_request","request_id":gid,"probe_id":probe,"tls_protocol":"TLSv1.3",
                       "client_verify":"SUCCESS","identity_allowed":1,"client_serial":ident["client_serial"],"status":200,"upstream_status":"200"})
                    mcp.extend([{"event":"upstream_request",**ident,"peer_sha256":fingerprint(c["upstream-client"]),"tls":"TLSv1.3","status":200},
                                {"event":"trusted_tool_receipt",**ident,"receipt_id":rid,"kingdom":k,"operation":op},
                                {"event":"tool_dispatch","request_id":rid,"kingdom":k,"operation":op,"outcome":"attempt","reason":"gate02_simulation_only"},
                                {"event":"tool_decision","request_id":rid,"kingdom":k,"operation":op,"outcome":"success","reason":"validated_receipt"}])
                    backends[k].append({"event":"backend_operation","request_id":rid,"kingdom":k,"operation":op,"outcome":"success","reason":"simulated"})
                res[mode]={"cases":{"sdk":{"protocol":PROTOCOL,"sdk":SDK_VERSION,"probe_id":probe,"spoof":mode=="exercise","traces":ts}}}
            sha=fingerprint(c["mcp-server"]);cases={
                "no-cert":{"kind":"TLS_REJECT","peer_sha256":sha,"tls":"TLSv1.3","reason":"TLSV13_ALERT_CERTIFICATE_REQUIRED"},
                "wrong-sni":{"kind":"TLS_REJECT","reason":"UNEXPECTED_EOF_WHILE_READING"}}
            for case,slug in (("ai-cert","client"),("same-profile-not-enrolled","other-peer")):
                deny=uuid.uuid4().hex
                cases[case]={"kind":"HTTP","status":403,"peer_sha256":sha,"tls":"TLSv1.3","error":"upstream_denied","deny_id":deny}
                mcp.append({"event":"upstream_reject","deny_id":deny,"reason":"unapproved_peer","peer_sha256":fingerprint(c[slug])})
            res["direct"]={"cases":cases}
            self.assertEqual(len(correlate(res,gw,mcp,backends,c)["traces"]),4)
            next(x for x in mcp if x.get("event")=="upstream_request")["client_identity"]="forged.invalid"
            with self.assertRaises(ValueError):correlate(res,gw,mcp,backends,c)
    def test_reject_bad_identity(self):
        with self.assertRaises(ValueError):Identity(client_identity="not-approved",client_serial="DEAD",client_cert_sha256="a"*64,gateway_request_id="b"*32)
if __name__=="__main__":unittest.main()
