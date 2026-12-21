import asyncio,contextlib,io,json,socket,threading,time,unittest,uuid,sys
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from datetime import timedelta
from unittest.mock import patch
import httpx,jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
BASE=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(BASE/"gate06/scripts"),str(BASE/"gate05/tests"),str(BASE/"gate05/scripts"),str(BASE/"gate04/tests"),str(BASE/"gate04/scripts"),str(BASE/"gate02/src")]
from test_gate05 import fixture,BackendTransport
from upstream_contracts import *
from oauth_contracts import Verifier,Denied,ISSUER,AUD,ENROLL_AUD,SCOPE,OTHER,CLIENT,Directory
from prepare_identity import realm_and_directory
from oauth_mcp import build_server,TrustedDispatcher,BoundMiddleware
from gateway_probe import tls_context
from gate06_common import objects,policies
from oauth_contracts import Settings as OauthSettings
from p10_mcp.contracts import parse_receipt
from validate_gate06 import correlate,NEG

def jwt_fixture():
    realm,directory,creds=realm_and_directory()
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    j=json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()));j.update(kid="lab-key",use="sig",alg="RS256")
    jwks={"keys":[j]}
    verifier=Verifier(jwks,directory)
    def make(client="p10-agent",key_override=None,header=None,**changes):
        p=next(x for x in directory.principals if x.client_id==client)
        t=int(time.time());claims={"iss":ISSUER,"aud":AUD,"sub":p.subject,"azp":client,"typ":"Bearer","iat":t,"exp":t+45,"scope":SCOPE}
        claims.update(changes)
        return jwt.encode(claims,key_override or key,algorithm="RS256",headers={"kid":"lab-key",**(header or {})})
    return realm,directory,creds,verifier,make
class Gate06Tests(unittest.TestCase):
    def test_claim_contracts(self):
        _,d,_,v,m=jwt_fixture()
        self.assertEqual(v.authorize(m(),CLIENT).client_id,"p10-agent")
        t=int(time.time())
        wrong=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        for token,reason in [
            (m(iss="https://wrong.invalid"),"wrong_issuer"),(m(aud=ENROLL_AUD),"wrong_audience"),
            (m(aud=[AUD,ENROLL_AUD]),"wrong_audience"),(m(exp=t-1,iat=t-30),"expired_token"),
            (m(iat=t+30,exp=t+45),"invalid_token"),(m(nbf=t+30),"invalid_token"),
            (m(scope="other"),"missing_scope"),(m("p10-other"),"certificate_token_mismatch"),
            (m(sub=str(uuid.uuid4())),"unenrolled_subject"),(m(azp="other-client"),"unenrolled_subject"),
            (m(key_override=wrong),"bad_signature"),(m(header={"kid":"unknown"}),"unknown_kid"),
            (m(header={"jku":"https://untrusted.invalid/keys"}),"algorithm_or_header"),
            (jwt.encode({"iss":ISSUER},"x"*32,algorithm="HS256",headers={"kid":"lab-key"}),"algorithm_or_header"),
            (m(typ="ID"),"invalid_claim_contract"),(m(cnf={"x5t#S256":"unverified"}),"invalid_claim_contract"),
            (m(exp=t+3600),"invalid_claim_contract"),("abc","malformed_token")]:
            with self.subTest(reason=reason):
                with self.assertRaises(Denied) as x:v.authorize(token,CLIENT)
                self.assertEqual(x.exception.reason,reason)
        self.assertEqual(v.claims(m(aud=ENROLL_AUD),ENROLL_AUD)["aud"],ENROLL_AUD)
    def test_realm_and_manifests(self):
        realm,d,creds,v,m=jwt_fixture()
        self.assertEqual(len(set(creds.values())),3)
        self.assertEqual({p.client_id for p in d.principals},{"p10-agent","p10-other"})
        for x in realm["clients"]:
            self.assertFalse(x["standardFlowEnabled"]);self.assertFalse(x["directAccessGrantsEnabled"])
            scope="enrollment-audience" if x["clientId"]=="p10-enroll" else "mcp-audience"
            self.assertIn(scope,x["defaultClientScopes"])
        with TemporaryDirectory() as tmp:
            p,f,c,_=fixture(tmp);c["keycloak"]=c["mcp-server"] # structural rendering fixture only; live guard requires independent real issuer leaf
            cfg=OauthSettings(run_id="0123456789",keycloak_image="test/kc@sha256:"+"c"*64)
            g1=SimpleNamespace(dns=SimpleNamespace(mode="pod-selector",namespace="kube-system",labels={"k8s-app":"kube-dns"}))
            g2=SimpleNamespace(image="test/mcp@sha256:"+"a"*64);g4=SimpleNamespace(image="test/nginx@sha256:"+"b"*64)
            manifest=objects(cfg,g1,g2,g4,c,d)
            blob=json.dumps(manifest)
            self.assertNotIn("PRIVATE KEY",blob)
            self.assertTrue(all(s not in blob for s in creds.values()))
            nginx=manifest["00-config.json"][0]["data"]["nginx.conf"]
            self.assertIn("proxy_set_header Authorization $http_authorization;",nginx)
            self.assertIn("proxy_pass_request_headers off;",nginx);self.assertIn("proxy_ssl_verify on;",nginx)
            self.assertIn("--http-enabled=false",blob)
            self.assertEqual(len(policies(cfg,g1)),5)
            self.assertNotIn("8080",json.dumps(policies(cfg,g1)))
    def test_real_tls_sdk_and_oauth_denials(self):
        _,d,_,v,m=jwt_fixture()
        with TemporaryDirectory() as tmp:
            p,f,c,_=fixture(tmp);out=io.StringIO()
            sock=socket.socket();sock.bind(("127.0.0.1",0));sock.listen();port=sock.getsockname()[1]
            with contextlib.redirect_stdout(out):
                server=build_server(p,f/"mcp-server-chain.crt",f/"mcp-server.key",p/"upstream-trust.crt",
                     port=port,host="127.0.0.1",dispatcher=TrustedDispatcher(transport=BackendTransport()),verifier=v)
                th=threading.Thread(target=lambda:server.run(sockets=[sock]),daemon=True);th.start()
                try:
                    for _ in range(100):
                        if server.started:break
                        time.sleep(.04)
                    self.assertTrue(server.started)
                    def ctx(slug):return tls_context(p/"root.crt",f/(slug+"-chain.crt"),f/(slug+".key"))
                    hdr={"Host":MCP_HOST+":8443","X-P10-Client-Identity":CLIENT,
                         "X-P10-Client-Serial":serial_hex(c["client"]),"X-P10-Client-Cert-SHA256":fingerprint(c["client"])}
                    original=socket.getaddrinfo
                    def resolve(host,*a,**kw):return original("127.0.0.1" if host in (MCP_HOST,MCP_HOST.encode()) else host,*a,**kw)
                    url="https://"+MCP_HOST+":"+str(port)+"/mcp";valid=m();seen={}
                    async def add_id(req):
                        gid=uuid.uuid4().hex;req.headers["X-P10-Gateway-Request-ID"]=gid
                        try:body=json.loads(req.content)
                        except (httpx.RequestNotRead,ValueError):return
                        if isinstance(body,dict) and body.get("method")=="tools/call":seen[body["params"]["arguments"]["kingdom"]]=gid
                    async def use_sdk():
                        async with httpx.AsyncClient(verify=ctx("upstream-client"),headers={**hdr,"Authorization":"Bearer "+valid},
                            event_hooks={"request":[add_id]},trust_env=False,timeout=8,limits=httpx.Limits(max_keepalive_connections=0)) as cli:
                            async with streamable_http_client(url,http_client=cli,terminate_on_close=False) as (read,write,sid):
                                async with ClientSession(read,write,read_timeout_seconds=timedelta(seconds=8)) as s:
                                    self.assertEqual((await s.initialize()).protocolVersion,PROTOCOL)
                                    self.assertEqual(len((await s.list_tools()).tools),5)
                                    result=[]
                                    for k in ("falcon","lindworm"):
                                        r=await s.call_tool("get_kingdom_status",{"kingdom":k})
                                        self.assertFalse(r.isError);rc=parse_receipt(r.structuredContent);self.assertEqual(rc.kingdom,k)
                                        result.append((rc.request_id,k))
                                    return result
                    body={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_kingdom_status","arguments":{"kingdom":"falcon"}}}
                    with patch("socket.getaddrinfo",side_effect=resolve):
                        for slug,tok,code in (("upstream-client",None,401),("upstream-client",m("p10-other"),403),
                            ("upstream-client",m(aud=ENROLL_AUD),401),("other-peer",valid,403)):
                            h={**hdr,"X-P10-Gateway-Request-ID":uuid.uuid4().hex}
                            if tok:h["Authorization"]="Bearer "+tok
                            with httpx.Client(verify=ctx(slug),trust_env=False,timeout=5) as cli:
                                r=cli.post(url,headers=h,json=body);self.assertEqual(r.status_code,code)
                        traces=asyncio.run(asyncio.wait_for(use_sdk(),timeout=25))
                finally:
                    server.should_exit=True;th.join(8);sock.close()
            logs=[]
            for line in out.getvalue().splitlines():
                try:logs.append(json.loads(line))
                except ValueError:pass
            self.assertNotIn(valid,out.getvalue());self.assertEqual(sum(x.get("event")=="upstream_reject" for x in logs),1)
            self.assertEqual(sum(x.get("event")=="oauth_decision" and x.get("decision")=="deny" for x in logs),3)
            for rid,k in traces:
                r=[x for x in logs if x.get("event")=="trusted_tool_receipt" and x.get("receipt_id")==rid]
                self.assertEqual(len(r),1);self.assertEqual(r[0]["gateway_request_id"],seen[k]);self.assertEqual(r[0]["oauth_client"],"p10-agent")
    def test_evidence_correlation_and_tamper(self):
        _,directory,_,v,_=jwt_fixture()
        with TemporaryDirectory() as tmp:
            p,f,c,_=fixture(tmp);res={};gw=[];backends={"falcon":[],"lindworm":[]}
            peer=fingerprint(c["upstream-client"]);ch=fingerprint(c["client"]);serial=serial_hex(c["client"])
            p=next(x for x in directory.principals if x.client_id=="p10-agent")
            ident={"oauth_client":p.client_id,"oauth_subject":p.subject}
            mcp=[{"event":"oauth_keyset","jwks_sha256":v.jwks_sha256},{"event":"upstream_tls_policy",
                "client_certificate_required":True,"tls_min":"TLSv1_3","tls_max":"TLSv1_3","server_name":MCP_HOST,
                "server_sha256":fingerprint(c["mcp-server"]),"approved_peer_sha256":peer}]
            def row(gid,pid,status):
                return {"event":"gateway_request","request_id":gid,"probe_id":pid,"tls_protocol":"TLSv1.3","client_verify":"SUCCESS",
                    "client_serial":serial,"identity_allowed":1,"status":status,"upstream_status":str(status)}
            for mode in ("exercise","after"):
                pid=uuid.uuid4().hex;traces=[]
                for k in backends:
                    gid=uuid.uuid4().hex;rid=str(uuid.uuid4());op="get_kingdom_status"
                    traces.append({"gateway_request_id":gid,"request_id":rid,"kingdom":k,"operation":op});gw.append(row(gid,pid,200))
                    base={"gateway_request_id":gid,"client_cert_sha256":ch};fields={"client_identity":CLIENT,"client_serial":serial}
                    mcp.extend([{"event":"oauth_decision",**base,"decision":"allow","reason":"verified_identity","peer_sha256":peer,**ident},
                        {"event":"upstream_request",**base,**fields,"peer_sha256":peer,"tls":"TLSv1.3","status":200},
                        {"event":"trusted_tool_receipt",**base,**fields,**ident,"receipt_id":rid,"kingdom":k,"operation":op},
                        {"event":"tool_dispatch","request_id":rid,"kingdom":k,"operation":op,"outcome":"attempt","reason":"gate02_simulation_only"},
                        {"event":"tool_decision","request_id":rid,"kingdom":k,"operation":op,"outcome":"success","reason":"validated_receipt"}])
                    backends[k].append({"event":"backend_operation","request_id":rid,"kingdom":k,"operation":op,"outcome":"success","reason":"simulated"})
                res[mode]={"jwks_sha256":v.jwks_sha256,"cases":{"sdk":{"probe_id":pid,"protocol":PROTOCOL,"sdk":SDK_VERSION,"traces":traces,"spoof":mode=="exercise"}}}
            for case,(status,reason) in NEG.items():
                gid=uuid.uuid4().hex;pid=uuid.uuid4().hex
                res["exercise"]["cases"][case]={"gateway_request_id":gid,"probe_id":pid,"status":status}
                gw.append(row(gid,pid,status));mcp.append({"event":"oauth_decision","gateway_request_id":gid,"decision":"deny","reason":reason,"status":status,"peer_sha256":peer,"client_cert_sha256":ch})
            gid,pid=uuid.uuid4().hex,uuid.uuid4().hex
            res["exercise"]["cases"]["token-without-cert"]={"gateway_id":gid,"probe_id":pid,"kind":"HTTP","status":403,
                "error":"client_certificate_required","tls":"TLSv1.3","peer_sha256":fingerprint(c["gateway"])}
            gw.append({"event":"gateway_request","request_id":gid,"probe_id":pid,"client_verify":"NONE","identity_allowed":0,"status":403,"upstream_status":"-"})
            self.assertEqual(len(correlate(res,gw,mcp,backends,c,directory)["traces"]),4)
            next(x for x in mcp if x.get("event")=="oauth_decision" and x.get("decision")=="allow")["oauth_subject"]="forged"
            with self.assertRaises(ValueError):correlate(res,gw,mcp,backends,c,directory)
if __name__=="__main__":unittest.main()
