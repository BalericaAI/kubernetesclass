"""Real per-generation local key creation, CSR-only signing, atomic paired activation."""
import os,shutil,time,json,hashlib,uuid
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
import httpx
from rotation_contracts import *
class IssuerUnavailable(Exception):pass
def new_key_csr(san):
    k=ec.generate_private_key(ec.SECP384R1())
    csr=x509.CertificateSigningRequestBuilder().subject_name(name(san)).sign(k,hashes.SHA384())
    require(csr.is_signature_valid and csr.subject==name(san),"CSR")
    return k,csr.public_bytes(serialization.Encoding.PEM).decode()
class Signer:
    def __init__(self,actor,cred,bootstrap,issuer,transport=None):
        self.actor=actor;_,self.san,self.role=ACTORS[actor]
        self.cred=cred;self.issuer=issuer
        self.http=httpx.Client(base_url=BAO_URL,verify=bao_context(bootstrap),trust_env=False,follow_redirects=False,
            timeout=httpx.Timeout(4,connect=2),transport=transport)
    def close(self):self.http.close()
    def token(self):
        try:r=self.http.post("/v1/auth/"+AUTH_MOUNT+"/login",json=self.cred.model_dump())
        except (httpx.HTTPError,TimeoutError):raise IssuerUnavailable() from None
        if r.status_code!=200:raise IssuerUnavailable()
        a=r.json()["auth"]
        require(set(a["policies"])=={"p10-"+self.role} and 0<a["lease_duration"]<=60,"Signing token outside role")
        return a["client_token"]
    def sign(self,csr,role=None,san=None):
        # Optional overrides used only in deliberate negative ACL tests. Worker production call selects its own role.
        t=self.token()
        try:r=self.http.post("/v1/pki-client/sign/"+(role or self.role),json={"csr":csr,"common_name":san or self.san},headers={"X-Vault-Token":t})
        except (httpx.HTTPError,TimeoutError):raise IssuerUnavailable() from None
        return r
    def verify_acl(self):
        _,other_san,other_role=ACTORS["lindworm" if self.actor=="falcon" else "falcon"]
        _,csr=new_key_csr(other_san)
        require(self.sign(csr,other_role,other_san).status_code==403,"Cross-role request not denied")
        require(self.sign(csr,self.role,other_san).status_code==403,"Other identity request not denied")
    def issue(self):
        key,csr=new_key_csr(self.san)
        r=self.sign(csr)
        if r.status_code!=200:raise IssuerUnavailable()
        d=r.json()["data"];require("private_key" not in d,"Signer exported key")
        c=x509.load_pem_x509_certificate(d["certificate"].encode())
        require(fingerprint(x509.load_pem_x509_certificate(d["issuing_ca"].encode()))==fingerprint(self.issuer),"Unexpected issuer")
        check_edge(c,self.issuer,self.san,key)
        require(400<=(c.not_valid_after_utc-now()).total_seconds()<=425,"Fresh 7-minute leaf")
        return key,c
class AtomicStore:
    def __init__(self,root,issuer,san):
        self.root=Path(root);self.issuer=issuer;self.san=san
        self.root.mkdir(mode=0o700,parents=True,exist_ok=False)
        self.seen=set()
    def activate(self,key,cert,generation):
        check_edge(cert,self.issuer,self.san,key)
        h=digest_spki(cert);require(h not in self.seen,"Key reuse")
        dest=self.root/("gen-"+str(generation));stage=self.root/(".stage-"+uuid.uuid4().hex)
        require(not dest.exists(),"Generation already exists")
        stage.mkdir(mode=0o700)
        try:
            for n,b in (("tls.crt",pem(cert)+pem(self.issuer)),("tls.key",key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))):
                fd=os.open(stage/n,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,"wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
            # Validate staged key/chain into TLS context before publishing.
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.load_cert_chain(stage/"tls.crt",stage/"tls.key")
            os.rename(stage,dest)
            link=self.root/(".current-"+uuid.uuid4().hex)
            link.symlink_to(dest.name,target_is_directory=True)
            os.replace(link,self.root/"current")
            self.seen.add(h)
            return dest
        finally:
            if stage.exists():shutil.rmtree(stage)
    def prune(self,generation):
        target=self.root/("gen-"+str(generation))
        require(target.resolve()!=(self.root/"current").resolve(),"Do not delete active pair")
        shutil.rmtree(target)
    def close(self):shutil.rmtree(self.root)
