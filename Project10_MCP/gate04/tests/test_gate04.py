import asyncio
from contextlib import redirect_stdout
from datetime import timedelta
import io
import json
import logging
from pathlib import Path
import socket
import ssl
import sys
import threading
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4
import httpx
import uvicorn
HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/"scripts"))
sys.path.insert(0,str(HERE.parent/"gate02/src"))
from gateway_contracts import *
from gateway_probe import raw_request,acceptable,tls_context,sdk_tools,make_untrusted
from gate04_common import objects,policies,safe_pod
from validate_gate04 import check_raw_log,trace_chain,verify_sdk_record
from p10_mcp.backend import build_backend
from p10_mcp.dispatcher import Dispatcher
from p10_mcp.server import build_app

def create_cert(k,cn,issuer,signer,ca=False,depth=None,eku=None,expired=False):
    t=now()
    before=t-timedelta(seconds=1800 if expired else 30)
    after=t-timedelta(seconds=60) if expired else t+timedelta(days=365 if ca else 0,seconds=0 if ca else 1700)
    b=(x509.CertificateBuilder().subject_name(name(cn)).issuer_name(issuer).public_key(k.public_key())
       .serial_number(x509.random_serial_number()).not_valid_before(before).not_valid_after(after)
       .add_extension(x509.BasicConstraints(ca,depth),True)
       .add_extension(x509.KeyUsage(not ca,False,False,False,False,ca,ca,False,False),True)
       .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()),False)
       .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()),False))
    if eku:b=b.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]),False).add_extension(x509.ExtendedKeyUsage([eku]),False)
    return b.sign(signer,hashes.SHA384())

def fixture(base):
    d=Path(base);pub=d/"public";fresh=d/"fresh";expired=d/"expired"
    for p in (pub,fresh,expired):p.mkdir(mode=0o700)
    key=lambda:ec.generate_private_key(ec.SECP384R1())
    rk=key();r=create_cert(rk,ROOT_CN,name(ROOT_CN),rk,True,1)
    ck=key();c=create_cert(ck,CLIENT_CA_CN,r.subject,rk,True,0)
    ik=key();i=create_cert(ik,INFRA_CA_CN,r.subject,rk,True,0)
    def leaf(folder,slug,cn,issuer,signer,eku,old=False):
        k=key();crt=create_cert(k,cn,issuer.subject,signer,eku=eku,expired=old)
        (folder/f"{slug}.crt").write_bytes(pem(crt))
        (folder/f"{slug}-chain.crt").write_bytes(pem(crt)+pem(issuer))
        path=folder/f"{slug}.key";path.write_bytes(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()));path.chmod(0o600)
        return crt
    gw=leaf(fresh,"gateway",GATEWAY,i,ik,ExtendedKeyUsageOID.SERVER_AUTH)
    client=leaf(fresh,"client",CLIENT,c,ck,ExtendedKeyUsageOID.CLIENT_AUTH)
    old=leaf(expired,"client",CLIENT,c,ck,ExtendedKeyUsageOID.CLIENT_AUTH,True)
    for filename,crt in (("root.crt",r),("pki-client.crt",c),("pki-infra.crt",i)):(pub/filename).write_bytes(pem(crt))
    previous={"facts":{"public_root_sha256":fingerprint(r),"issuing_ca_sha256":{"pki-client":fingerprint(c),"pki-infra":fingerprint(i)}}}
    return pub,fresh,expired,previous

class ContractTests(unittest.TestCase):
    def test_profiles_and_manifests(self):
        with TemporaryDirectory() as d:
            p,f,e,prev=fixture(d);certs=inputs(p,f,e,prev,min_remaining=720)
            cfg=Settings(image="example/repo/nginx@sha256:"+"a"*64,run_id="0123456789")
            g1=SimpleNamespace(dns=SimpleNamespace(mode="pod-selector",namespace="kube-system",labels={"k8s-app":"kube-dns"}))
            g2=SimpleNamespace(image="example/repo/mcp@sha256:"+"b"*64)
            result=objects(cfg,g1,g2,certs)
            self.assertEqual([len(v) for v in result.values()],[4,5,2,1,1,1])
            nginx=result["00-config.json"][0]["data"]["nginx.conf"]
            self.assertIn(serial_hex(certs["client"]),nginx)
            self.assertNotIn("__CLIENT_SERIAL__",nginx)
            for token in ("ssl_verify_client on;","ssl_protocols TLSv1.3;","ssl_session_tickets off;",
                 "proxy_pass_request_headers off;","proxy_next_upstream off;","error_page 495 = @invalid_certificate;"):
                self.assertIn(token,nginx)
            self.assertNotIn("PRIVATE KEY",json.dumps(result))
            service=result["02-gateway.json"][1]["spec"]
            self.assertEqual(service["type"],"ClusterIP");self.assertEqual(service["ports"][0]["targetPort"],8443)
            denied=result["04-denied.json"][0]["spec"]["template"]["spec"]
            self.assertFalse(any("secret" in v for v in denied["volumes"]))
            self.assertTrue(safe_pod(denied,denied))
            self.assertNotIn('0.0.0.0/0',json.dumps(result["01-policies.json"]))
            with self.assertRaises(ValueError):inputs(p,f,f,prev)
            prev["facts"]["public_root_sha256"]="bad"
            with self.assertRaises(ValueError):inputs(p,f,e,prev)
    def test_audit_negative_requires_no_upstream(self):
        pid=uuid4().hex;gid=uuid4().hex;gw_hash="a"*64
        result={"probe_id":pid,"kind":"HTTP","peer_sha256":gw_hash,"tls":"TLSv1.3","status":403,
                "gateway_id":gid,"error":"client_certificate_invalid"}
        log={"probe_id":pid,"request_id":gid,"status":403,"tls_protocol":"TLSv1.3","identity_allowed":0,
             "client_verify":"FAILED:certificate has expired","client_serial":"AB","upstream_status":"-"}
        self.assertTrue(check_raw_log("expired-certificate",result,[log],"CD",gw_hash,"AB"))
        self.assertFalse(check_raw_log("expired-certificate",result,[dict(log,upstream_status="200")],"CD",gw_hash,"AB"))
        self.assertFalse(check_raw_log("expired-certificate",result,[dict(log,client_verify="FAILED:self-signed certificate")],"CD",gw_hash,"AB"))
        self.assertFalse(check_raw_log("expired-certificate",dict(result,kind="INCONCLUSIVE"),[],"CD",gw_hash,"AB"))
    def test_serial_hex_format(self):
        # NGINX's OpenSSL ASN.1 integer output is byte-aligned uppercase hexadecimal.
        self.assertEqual(serial_hex(SimpleNamespace(serial_number=0xabc)),"0ABC")
    def test_raw_real_tls(self):
        with TemporaryDirectory() as d:
            p,f,e,prev=fixture(d);certs=inputs(p,f,e,prev)
            root=p/"root.crt";gw_hash=fingerprint(certs["gateway"])
            server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.minimum_version=server.maximum_version=ssl.TLSVersion.TLSv1_3
            server.load_cert_chain(f/"gateway-chain.crt",f/"gateway.key")
            server.load_verify_locations(root);server.verify_mode=ssl.CERT_REQUIRED
            def request(ctx,label,**kwargs):
                with socket.socket() as ls:
                    ls.bind(("127.0.0.1",0));ls.listen();ls.settimeout(5)
                    port=ls.getsockname()[1]
                    def serve():
                        try:
                            raw,_=ls.accept()
                            with raw:
                                raw.settimeout(5)
                                with server.wrap_socket(raw,server_side=True) as conn:
                                    data=conn.recv(8192)
                                    if data:
                                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-P10-Gateway-Request-ID: "+b"a"*32+b"\r\nConnection: close\r\n\r\n{}")
                        except (OSError,ssl.SSLError):pass
                    t=threading.Thread(target=serve,daemon=True);t.start()
                    r=raw_request(ctx,uuid4().hex,gw_hash,host="127.0.0.1",port=port,**kwargs);t.join(6)
                    self.assertTrue(acceptable(label,r,gw_hash),(label,r))
            trusted=tls_context(root,f/"client-chain.crt",f/"client.key")
            request(trusted,"trusted-transport")
            request(tls_context(root),"no-certificate")
            request(tls_context(root,e/"client-chain.crt",e/"client.key"),"expired-certificate")
            with TemporaryDirectory() as extra:
                c,k=make_untrusted(extra);request(tls_context(root,c,k),"untrusted-issuer")
            request(trusted,"wrong-server-hostname",sni="wrong.invalid")
            request(tls_context(root,f/"client-chain.crt",f/"client.key",ssl.TLSVersion.TLSv1_2,ssl.TLSVersion.TLSv1_2),"tls12-rejected")
            request(trusted,"trusted-transport")

class SDKIntegration(unittest.IsolatedAsyncioTestCase):
    async def test_actual_mcp_sdk_over_mtls(self):
        # Actual MCP and separate backends over real loopback TLS. No NGINX in this local fixture.
        with TemporaryDirectory() as d:
            p,f,e,prev=fixture(d);certs=inputs(p,f,e,prev);root=p/"root.crt"
            sockets=[]
            for _ in range(3):
                s=socket.socket();s.bind(("127.0.0.1",0));s.listen(32);sockets.append(s)
            ports=[s.getsockname()[1] for s in sockets]
            routes={k:f"http://127.0.0.1:{port}/operation" for k,port in zip(("falcon","lindworm"),ports)}
            app=build_app(Dispatcher(routes=routes),[f"{GATEWAY}:{ports[2]}"])
            configs=[uvicorn.Config(build_backend(k),log_level="critical",access_log=False,lifespan="on") for k in ("falcon","lindworm")]
            tls=uvicorn.Config(app,access_log=False,log_level="critical",lifespan="on",
               ssl_certfile=str(f/"gateway-chain.crt"),ssl_keyfile=str(f/"gateway.key"),ssl_ca_certs=str(root),ssl_cert_reqs=ssl.CERT_REQUIRED)
            tls.load();tls.ssl.minimum_version=tls.ssl.maximum_version=ssl.TLSVersion.TLSv1_3
            configs.append(tls)
            servers=[uvicorn.Server(c) for c in configs]
            orig=socket.getaddrinfo
            def resolving(host,*args,**kwargs):
                if host in (GATEWAY,GATEWAY.encode()):host="127.0.0.1"
                return orig(host,*args,**kwargs)
            for logger in ("mcp","httpx","httpcore"):logging.getLogger(logger).setLevel(logging.CRITICAL)
            capture=io.StringIO()
            with redirect_stdout(capture):
                tasks=[asyncio.create_task(server.serve(sockets=[sock])) for server,sock in zip(servers,sockets)]
                try:
                    for _ in range(100):
                        if all(s.started for s in servers):break
                        await asyncio.sleep(.03)
                    self.assertTrue(all(s.started for s in servers))
                    ctx=tls_context(root,f/"client-chain.crt",f/"client.key")
                    with patch("socket.getaddrinfo",resolving):
                        a=await sdk_tools(ctx,uuid4().hex,url=f"https://{GATEWAY}:{ports[2]}/mcp")
                        b=await sdk_tools(ctx,uuid4().hex,url=f"https://{GATEWAY}:{ports[2]}/mcp")
                finally:
                    for s in servers:s.should_exit=True
                    await asyncio.gather(*tasks)
                    for sock in sockets:sock.close()
            rec=[json.loads(x) for x in capture.getvalue().splitlines()]
            m=[x for x in rec if x["event"]!="backend_operation"]
            backends={k:[r for r in rec if r["event"]=="backend_operation" and r["kingdom"]==k] for k in ("falcon","lindworm")}
            self.assertTrue(trace_chain(a["traces"]+b["traces"],m,backends))
            self.assertFalse(trace_chain(a["traces"]+b["traces"],m[:-1],backends))

if __name__=="__main__":unittest.main()
