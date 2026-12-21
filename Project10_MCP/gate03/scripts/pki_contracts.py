"""Deterministic certificate profiles; no runtime AI or implicit trust."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
import os
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from pydantic import BaseModel, ConfigDict, Field

VERSION="2.7.4"
API_HOST="openbao.p10-pki.svc.cluster.local"
API_URL="https://127.0.0.1:18200"
ROOT_CN="Project10 Offline Root CA"
BOOT_ROOT_CN="Project10 Offline Bootstrap CA"
CLIENT_CA_CN="Project10 Client Issuing CA"
INFRA_CA_CN="Project10 Infrastructure Issuing CA"
LEAF_TTL="30m"
LEAF_SECONDS=1800

@dataclass(frozen=True)
class Profile:
    mount:str
    role:str
    cn:str
    issuer_cn:str
    eku:x509.ObjectIdentifier
    @property
    def path(self):return f"{self.mount}/sign/{self.role}"
    @property
    def policy(self):return f"p10-{self.role}"

CLIENT=Profile("pki-client","gate04-client","agent.p10-security-testing.svc.cluster.local",CLIENT_CA_CN,ExtendedKeyUsageOID.CLIENT_AUTH)
SERVER=Profile("pki-infra","gate04-gateway","mcp-gateway.p10-mcp-gateway.svc.cluster.local",INFRA_CA_CN,ExtendedKeyUsageOID.SERVER_AUTH)
PROFILES={"client":CLIENT,"gateway":SERVER}
MOUNTS={"pki-client":CLIENT_CA_CN,"pki-infra":INFRA_CA_CN}
class Settings(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    image:str=Field(pattern=r"^[a-z0-9][a-z0-9._:/-]+@sha256:[0-9a-f]{64}$")
    storage_class:str=Field(pattern=r"^[a-z0-9][a-z0-9.-]{0,62}$")

def require(ok,msg):
    if not ok:raise ValueError(msg)

def now():return datetime.now(timezone.utc)
def key():return ec.generate_private_key(ec.SECP384R1())
def name(cn):return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,cn)])
def p384(pub):return isinstance(pub,ec.EllipticCurvePublicKey) and isinstance(pub.curve,ec.SECP384R1)
def spki(pub):return pub.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
def fingerprint(cert):return cert.fingerprint(hashes.SHA256()).hex()
def cert_bytes(cert):return cert.public_bytes(serialization.Encoding.PEM)
def csr_bytes(csr):return csr.public_bytes(serialization.Encoding.PEM)
def read_cert(path):return x509.load_pem_x509_certificate(Path(path).read_bytes())
def read_csr(path):return x509.load_pem_x509_csr(Path(path).read_bytes())
def load_key(path,password=None):return serialization.load_pem_private_key(Path(path).read_bytes(),password=password)
def write_new(path,data,mode=0o600):
    # Never overwrite private material or existing ceremony artifacts; refuse symlink final component.
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,mode)
    with os.fdopen(fd,"wb") as f:f.write(data)
def write_key(path,k,password=None):
    enc=serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    write_new(path,k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,enc))
def make_csr(k,cn,sans=None):
    b=x509.CertificateSigningRequestBuilder().subject_name(name(cn))
    if sans:b=b.add_extension(x509.SubjectAlternativeName(sans),False)
    return b.sign(k,hashes.SHA384())
def validate_csr(csr,cn):
    require(csr.is_signature_valid and csr.subject==name(cn) and p384(csr.public_key()),"CSR signature/subject/curve mismatch")
def usage(ca=False):
    return x509.KeyUsage(digital_signature=not ca,content_commitment=False,key_encipherment=False,
        data_encipherment=False,key_agreement=False,key_cert_sign=ca,crl_sign=ca,encipher_only=False,decipher_only=False)
def build_cert(subject,pub,issuer,signer,days=None,seconds=None,ca=False,pathlen=None,sans=None,eku=None):
    t=now()
    ttl=timedelta(days=days) if days is not None else timedelta(seconds=seconds)
    b=(x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
       .public_key(pub).serial_number(x509.random_serial_number()).not_valid_before(t-timedelta(seconds=30))
       .not_valid_after(t+ttl)
       .add_extension(x509.BasicConstraints(ca=ca,path_length=pathlen),True)
       .add_extension(usage(ca),True)
       .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub),False)
       .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()),False))
    if sans:b=b.add_extension(x509.SubjectAlternativeName(sans),False)
    if eku:b=b.add_extension(x509.ExtendedKeyUsage([eku]),False)
    return b.sign(signer,hashes.SHA384())
def valid_time(cert):
    t=now()
    return cert.not_valid_before_utc<=t<cert.not_valid_after_utc
def check_ca(cert,cn,pathlen,issuer=None):
    require(cert.subject==name(cn) and p384(cert.public_key()) and valid_time(cert),"CA name/curve/validity")
    require(cert.extensions.get_extension_for_class(x509.BasicConstraints).value==x509.BasicConstraints(True,pathlen),"CA path length")
    u=cert.extensions.get_extension_for_class(x509.KeyUsage).value
    require(u.key_cert_sign and u.crl_sign,"CA key usage")
    cert.verify_directly_issued_by(issuer or cert)
    if issuer:require(cert.not_valid_after_utc<=issuer.not_valid_after_utc,"CA exceeds root validity")
def check_leaf(cert,issuer,k,cn,sans,eku,max_seconds):
    require(cert.subject==name(cn) and p384(cert.public_key()) and spki(cert.public_key())==spki(k.public_key()),"Leaf subject/curve/key mismatch")
    cert.verify_directly_issued_by(issuer)
    require(valid_time(cert) and cert.not_valid_after_utc<=issuer.not_valid_after_utc,"Leaf validity")
    lifetime=(cert.not_valid_after_utc-cert.not_valid_before_utc).total_seconds()
    require(0<lifetime<=max_seconds+60,"Leaf lifetime exceeds bounded profile")
    require(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False,"Leaf must not be CA")
    u=cert.extensions.get_extension_for_class(x509.KeyUsage).value
    require(u.digital_signature and not u.key_cert_sign and not u.crl_sign and not u.key_encipherment and not u.key_agreement,"Leaf key usage")
    require(list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)==sans,"Exact SAN mismatch")
    require(list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)==[eku],"Exact EKU mismatch")
def listener_sans():return [x509.DNSName(API_HOST),x509.IPAddress(ip_address("127.0.0.1"))]
def role(p):
    # No input-provided SANs; CN comes from the ACL-pinned request, not from CSR.
    return {"allowed_domains":[p.cn],"allow_bare_domains":True,"allow_subdomains":False,
            "allow_glob_domains":False,"allow_any_name":False,"allow_localhost":False,
            "allow_ip_sans":False,"allowed_uri_sans":[],"allowed_other_sans":[],
            "allow_wildcard_certificates":False,"enforce_hostnames":True,
            "require_cn":True,"use_csr_common_name":False,"use_csr_sans":False,
            "key_type":"ec","key_bits":384,"key_usage":["DigitalSignature"],
            "server_flag":p.eku==ExtendedKeyUsageOID.SERVER_AUTH,"client_flag":p.eku==ExtendedKeyUsageOID.CLIENT_AUTH,
            "code_signing_flag":False,"email_protection_flag":False,
            "ttl":LEAF_TTL,"max_ttl":LEAF_TTL,"not_before_duration":"30s",
            "no_store":False,"basic_constraints_valid_for_non_ca":True}
def policy(p):
    # Allow only request fields and values required to create one exact profile.
    return f'''path "{p.path}" {{
  capabilities = ["update"]
  required_parameters = ["csr", "common_name"]
  allowed_parameters = {{
    "csr" = []
    "common_name" = ["{p.cn}"]
  }}
}}
'''
def sign_body(p,csr):
    return {"csr":csr_bytes(csr).decode(),"common_name":p.cn}
