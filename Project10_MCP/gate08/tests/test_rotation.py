import asyncio,contextlib,io,json,sys,unittest,uuid,os
from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import timedelta
from types import SimpleNamespace
import httpx
BASE=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(BASE/n) for n in ("gate08/scripts","gate07/tests","gate07/scripts","gate06/tests","gate06/scripts","gate05/tests","gate05/scripts","gate04/tests","gate04/scripts","gate02/src")]
from test_gate06 import jwt_fixture
from test_gate05 import fixture
from test_gate04 import create_cert
from rotation_contracts import *
from rotator import AtomicStore,Signer,IssuerUnavailable,new_key_csr
from gate08_common import objects,Gate08Settings,policies,SECRETS
from gate07_common import Gate07Settings
from oauth_contracts import Settings as OAuthSettings
from cryptography.x509.oid import ExtensionOID
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
def ca_fixture(path):
    sk=ec.generate_private_key(ec.SECP384R1());ca=create_cert(sk,CLIENT_CA_CN,name(CLIENT_CA_CN),sk,True,0)
    (path/"ca.crt").write_bytes(pem(ca))
    return sk,ca
def leaf(pub,san,ca,sk,ttl=420,at=None):
    t=at or now()
    return (x509.CertificateBuilder().subject_name(name(san)).issuer_name(ca.subject).public_key(pub)
      .serial_number(x509.random_serial_number()).not_valid_before(t-timedelta(seconds=30)).not_valid_after(t+timedelta(seconds=ttl))
      .add_extension(x509.BasicConstraints(False,None),True)
      .add_extension(x509.KeyUsage(True,False,False,False,False,False,False,False,False),True)
      .add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]),False)
      .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),False).sign(sk,hashes.SHA384()))
def crl_bytes(ca,sk,revoked=None,stale=False):
    t=now();b=(x509.CertificateRevocationListBuilder().issuer_name(ca.subject)
       .last_update(t-timedelta(seconds=120 if stale else 2)).next_update(t+timedelta(seconds=-1 if stale else 120)))
    if revoked:b=b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(revoked).revocation_date(t-timedelta(seconds=1)).build())
    return b.sign(sk,hashes.SHA384()).public_bytes(serialization.Encoding.DER)
class RotationTests(unittest.IsolatedAsyncioTestCase):
    def test_signer_and_atomic_store(self):
        with TemporaryDirectory() as d:
            path=Path(d);sk,ca=ca_fixture(path);requests=[]
            def respond(r):
                j=json.loads(r.content);requests.append((r.url.path,j))
                if r.url.path.endswith("/login"):
                    return httpx.Response(200,json={"auth":{"policies":["p10-gate08-falcon"],"lease_duration":60,"client_token":"unit-fixture"}})
                if r.url.path!="/v1/pki-client/sign/gate08-falcon" or j["common_name"]!=CLIENT:
                    return httpx.Response(403)
                csr=x509.load_pem_x509_csr(j["csr"].encode());self.assertTrue(csr.is_signature_valid)
                self.assertEqual(set(j),{"csr","common_name"})
                self.assertNotIn("PRIVATE KEY",j["csr"])
                c=leaf(csr.public_key(),CLIENT,ca,sk)
                return httpx.Response(200,json={"data":{"certificate":pem(c).decode(),"issuing_ca":pem(ca).decode()}})
            signer=Signer("falcon",Enrollment(role_id="fixture",secret_id="fixture"),path/"ca.crt",ca,httpx.MockTransport(respond))
            signer.verify_acl()
            store=AtomicStore(path/"keys",ca,CLIENT)
            old=[]
            for i in range(4):
                k,c=signer.issue();target=store.activate(k,c,i);old.append((k,c))
                self.assertEqual((store.root/"current").resolve(),target)
                self.assertEqual((target/"tls.key").stat().st_mode & 0o777,0o600)
                self.assertEqual(spki(serialization.load_pem_private_key((target/"tls.key").read_bytes(),None).public_key()),spki(c.public_key()))
            self.assertEqual(len({digest_spki(c) for k,c in old}),4)
            with self.assertRaises(ValueError):store.activate(*old[0],5)
            with self.assertRaises(ValueError):store.activate(old[0][0],old[1][1],5)
            self.assertEqual((store.root/"current").readlink(),Path("gen-3"))
            store.close();self.assertFalse(store.root.exists());signer.close()
    async def test_real_crl_signature_and_failure(self):
        with TemporaryDirectory() as d:
            path=Path(d);sk,ca=ca_fixture(path);k,_=new_key_csr(CLIENT);c=leaf(k.public_key(),CLIENT,ca,sk)
            ctx=bao_context(path/"ca.crt")
            good=crl_bytes(ca,sk)
            self.assertIsNotNone(await approve_edge(c,ca,CLIENT,ctx,httpx.MockTransport(lambda r:httpx.Response(200,content=good))))
            for data,reason in [(crl_bytes(ca,sk,c.serial_number),"certificate_revoked"),(crl_bytes(ca,sk,stale=True),"revocation_status_unavailable"),(b"wrong","revocation_status_unavailable")]:
                with self.assertRaises(EdgeRejected) as exc:
                    await approve_edge(c,ca,CLIENT,ctx,httpx.MockTransport(lambda r:httpx.Response(200,content=data)))
                self.assertEqual(exc.exception.reason,reason)
            def offline(_):raise httpx.ConnectTimeout("test fixture")
            with self.assertRaises(EdgeRejected) as exc:await approve_edge(c,ca,CLIENT,ctx,httpx.MockTransport(offline))
            self.assertEqual(exc.exception.status,503)
            with self.assertRaises(ValueError):check_edge(leaf(k.public_key(),CLIENT,ca,sk,1800),ca,CLIENT)
            with self.assertRaises(ValueError):check_edge(c,ca,OTHER)
            with self.assertRaises(ValueError):check_edge(c,ca,CLIENT,at=c.not_valid_after_utc)
    def test_manifest_boundaries(self):
        _,directory,_,_,_=jwt_fixture()
        with TemporaryDirectory() as d:
            _,_,certs,_=fixture(d);certs.update({"other-client":certs["other-peer"],"keycloak":certs["mcp-server"],"opa":certs["gateway"],"pdp-client":certs["upstream-client"],"bootstrap-root":certs["root"]})
            g1=SimpleNamespace(dns=SimpleNamespace(mode="pod-selector",namespace="kube-system",labels={"k8s-app":"kube-dns"}))
            g2=SimpleNamespace(image="test/mcp@sha256:"+"a"*64);g4=SimpleNamespace(image="test/nginx@sha256:"+"b"*64)
            cfg=Gate08Settings(run_id="0123456789");prior=OAuthSettings(run_id="1111111111",keycloak_image="test/kc@sha256:"+"c"*64);g7=Gate07Settings(run_id="2222222222",opa_image="test/opa@sha256:"+"d"*64)
            m=objects(cfg,g1,g2,g4,prior,g7,certs,directory)
            nginx=m["00-config.json"][0]["data"]["nginx.conf"]
            self.assertIn("proxy_set_header X-P10-Client-Certificate $ssl_client_escaped_cert;",nginx)
            self.assertNotIn("p10_client_hash",nginx);self.assertIn("ssl_verify_client on;",nginx);self.assertIn("proxy_ssl_verify on;",nginx)
            self.assertNotIn("PRIVATE KEY",json.dumps(m))
            self.assertNotIn("client.crt",m["00-config.json"][3]["data"])
            for job in m["07-rotate.json"]+m["08-recover.json"]:
                p=job["spec"]["template"]["spec"];actor=p["containers"][0]["args"][0]
                self.assertEqual(p["serviceAccountName"],"gate08-"+actor+"-sa")
                self.assertFalse(p["automountServiceAccountToken"])
                self.assertEqual([v["secret"]["secretName"] for v in p["volumes"] if "secret" in v],["p10-gate08-"+actor+"-enrollment"])
                self.assertEqual(next(v for v in p["volumes"] if v["name"]=="rotation")["emptyDir"]["medium"],"Memory")
            self.assertEqual([len(v) for v in policies(cfg,g1).values()],[4,2])
            self.assertIn("p10-gate07-policy",json.dumps(m["04-opa.json"]))
