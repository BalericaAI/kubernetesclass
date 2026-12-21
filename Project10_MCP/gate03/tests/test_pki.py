import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import ssl
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from pki_contracts import *
from tls_proof import proofs
from gate03_common import objects,previous_report
from validate_gate03 import subset,role_matches

def hierarchy():
    rk=key();root=build_cert(name(ROOT_CN),rk.public_key(),name(ROOT_CN),rk,days=3650,ca=True,pathlen=1)
    issuers={};keys={}
    for mount,cn in MOUNTS.items():
        ik=key();issuers[mount]=build_cert(name(cn),ik.public_key(),root.subject,rk,days=365,ca=True,pathlen=0);keys[mount]=ik
    return root,issuers,keys

def leaf(p,issuer,ik,k=None,sans=None,eku=None,seconds=LEAF_SECONDS):
    k=k or key()
    return k,build_cert(name(p.cn),k.public_key(),issuer.subject,ik,seconds=seconds,
                        sans=sans if sans is not None else [x509.DNSName(p.cn)],eku=eku or p.eku)

class PKITest(unittest.TestCase):
    def test_ca_hierarchy_and_key_location(self):
        root,issuers,_=hierarchy();check_ca(root,ROOT_CN,1)
        for mount,cn in MOUNTS.items():check_ca(issuers[mount],cn,0,root)
        self.assertEqual(len({spki(c.public_key()) for c in [root,*issuers.values()]}),3)
        with self.assertRaises(ValueError):check_ca(issuers[CLIENT.mount],CLIENT_CA_CN,1,root)
    def test_private_key_encryption_and_no_overwrite(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"root.key";k=key()
            write_key(p,k,b"sample-local-test-password")
            self.assertEqual(p.stat().st_mode&0o777,0o600)
            self.assertIn(b"ENCRYPTED PRIVATE KEY",p.read_bytes())
            self.assertEqual(spki(load_key(p,b"sample-local-test-password").public_key()),spki(k.public_key()))
            with self.assertRaises(FileExistsError):write_key(p,key())
    def test_exact_leaf_contract(self):
        root,issuers,keys=hierarchy();i=issuers[CLIENT.mount];ik=keys[CLIENT.mount]
        k,c=leaf(CLIENT,i,ik)
        check_leaf(c,i,k,CLIENT.cn,[x509.DNSName(CLIENT.cn)],CLIENT.eku,LEAF_SECONDS)
        variants=[leaf(CLIENT,i,ik,sans=[x509.DNSName(CLIENT.cn),x509.DNSName("wrong.invalid")]),
                 leaf(CLIENT,i,ik,eku=SERVER.eku),leaf(CLIENT,i,ik,seconds=86400),
                 leaf(CLIENT,i,ik,k=ec.generate_private_key(ec.SECP256R1()))]
        for badk,badc in variants:
            with self.assertRaises(ValueError):check_leaf(badc,i,badk,CLIENT.cn,[x509.DNSName(CLIENT.cn)],CLIENT.eku,LEAF_SECONDS)
        with self.assertRaises(ValueError):check_leaf(c,i,key(),CLIENT.cn,[x509.DNSName(CLIENT.cn)],CLIENT.eku,LEAF_SECONDS)
    def test_real_tls_handshakes(self):
        root,issuers,keys=hierarchy()
        client=leaf(CLIENT,issuers[CLIENT.mount],keys[CLIENT.mount])
        server=leaf(SERVER,issuers[SERVER.mount],keys[SERVER.mount])
        outcome=proofs(root,issuers,server,client)
        self.assertEqual(outcome,dict.fromkeys(outcome,True),outcome)
    def test_roles_exact_acl(self):
        for p in PROFILES.values():
            r=role(p);self.assertFalse(r["use_csr_sans"]);self.assertFalse(r["use_csr_common_name"])
            self.assertEqual(r["allowed_domains"],[p.cn])
            self.assertEqual(r["max_ttl"],"30m")
            self.assertNotIn('path "*"',policy(p))
            self.assertIn('required_parameters = ["csr", "common_name"]',policy(p))
            actual={**r,"ttl":1800,"max_ttl":1800,"not_before_duration":30,"issuer_ref":"default"}
            self.assertTrue(role_matches(p,actual))
            self.assertFalse(role_matches(p,{**actual,"allow_any_name":True}))
    def test_static_manifest(self):
        cfg=Settings(image="us-east1-docker.pkg.dev/project/repo/openbao@sha256:"+"0"*64,storage_class="standard-rwo")
        r=objects(cfg);self.assertEqual([len(v) for v in r.values()],[2,1,1])
        pod=r["02-openbao.json"][0]["spec"]["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual([v["secret"]["secretName"] for v in pod["volumes"] if "secret" in v],["openbao-listener-tls"])
        self.assertTrue(pod["containers"][0]["securityContext"]["readOnlyRootFilesystem"])
        hcl=r["00-storage-config.json"][0]["data"]["openbao.hcl"]
        self.assertIn('storage "raft"',hcl)
        self.assertIn('tls_min_version = "tls13"',hcl)
        self.assertNotIn('tls_disable',hcl)
        self.assertEqual(r["01-service.json"][0]["spec"]["type"],"ClusterIP")
        self.assertTrue(subset(pod,pod))
    def test_previous_evidence_hash(self):
        import json,hashlib
        with TemporaryDirectory() as d:
            c=Path(d)/"c.json";c.write_text("{}");p=Path(d)/"live.json"
            p.write_text(json.dumps({"project":"Project10","gate":"02","phase":"live","status":"PASS",
                "config_sha256":hashlib.sha256(c.read_bytes()).hexdigest(),"checks":[{"status":"PASS"}]}))
            p.with_suffix(".json.sha256").write_text(hashlib.sha256(p.read_bytes()).hexdigest()+"  live.json")
            previous_report(p,"02",c);p.write_text("{}")
            with self.assertRaises(ValueError):previous_report(p,"02",c)

if __name__=="__main__":unittest.main()
