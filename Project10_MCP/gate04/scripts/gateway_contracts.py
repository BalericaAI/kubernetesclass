"""Gate04 deterministic binding of the actual Gate03 leaf credentials."""
from datetime import datetime,timezone
from pathlib import Path
from pydantic import BaseModel, ConfigDict, Field
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID,NameOID

GATEWAY="mcp-gateway.p10-mcp-gateway.svc.cluster.local"
CLIENT="agent.p10-security-testing.svc.cluster.local"
MCP_HOST="mcp-server.p10-mcp.svc.cluster.local"
URL="https://"+GATEWAY+"/mcp"
NGINX_VERSION="1.30.9"
SDK_VERSION="1.30.0"
PROTOCOL="2025-11-25"
LEAF_SECONDS=1800
CLIENT_CA_CN="Project10 Client Issuing CA"
INFRA_CA_CN="Project10 Infrastructure Issuing CA"
ROOT_CN="Project10 Offline Root CA"
GW_NS="p10-mcp-gateway"
TEST_NS="p10-security-testing"
MCP_NS="p10-mcp"
GW_SECRET="p10-gate04-gateway-tls"
CLIENT_SECRET="p10-gate04-client-tls"
EXPIRED_SECRET="p10-gate04-expired-client-tls"
ROOT=Path(__file__).resolve().parents[1]

class Settings(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    image:str=Field(pattern=r"^[a-z0-9][a-z0-9._:/-]+@sha256:[0-9a-f]{64}$")
    run_id:str=Field(pattern=r"^[a-f0-9]{10}$")

def require(condition,message="Unexpected result"):
    if not condition:raise ValueError(message)
def now():return datetime.now(timezone.utc)
def name(cn):return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,cn)])
def p384(pub):return isinstance(pub,ec.EllipticCurvePublicKey) and isinstance(pub.curve,ec.SECP384R1)
def spki(pub):return pub.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
def fingerprint(cert):return cert.fingerprint(hashes.SHA256()).hex()
def pem(cert):return cert.public_bytes(serialization.Encoding.PEM)
def loadcrt(path):return x509.load_pem_x509_certificate(Path(path).read_bytes())
def loadkey(path):return serialization.load_pem_private_key(Path(path).read_bytes(),password=None)
def serial_hex(cert):
    n=cert.serial_number
    return format(n,"X").zfill(2*((n.bit_length()+7)//8))
def ca_check(cert,cn,depth,root=None):
    require(cert.subject==name(cn) and p384(cert.public_key()) and cert.not_valid_before_utc<=now()<cert.not_valid_after_utc,"CA profile")
    require(cert.extensions.get_extension_for_class(x509.BasicConstraints).value==x509.BasicConstraints(True,depth),"CA constraints")
    usage=cert.extensions.get_extension_for_class(x509.KeyUsage).value
    require(usage.key_cert_sign and usage.crl_sign,"CA key usage")
    cert.verify_directly_issued_by(root or cert)

def leaf_check(cert,key,issuer,cn,eku,expired=False,min_remaining=0):
    # Check expired test cert cryptographically without pretending time verification passed.
    require(cert.subject==name(cn) and p384(cert.public_key()) and spki(cert.public_key())==spki(key.public_key()),"Leaf name/key/curve")
    cert.verify_directly_issued_by(issuer)
    require(cert.not_valid_after_utc<=issuer.not_valid_after_utc,"Leaf lifetime exceeds issuer")
    lifetime=(cert.not_valid_after_utc-cert.not_valid_before_utc).total_seconds()
    require(0<lifetime<=LEAF_SECONDS+60,"Leaf lifetime outside bootstrap profile")
    require(cert.not_valid_before_utc<=now(),"Leaf not-yet-valid")
    remaining=(cert.not_valid_after_utc-now()).total_seconds()
    require(remaining<0 if expired else remaining>min_remaining,"Expired fixture must be expired; fresh pair must have sufficient time")
    require(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False,"Leaf is CA")
    u=cert.extensions.get_extension_for_class(x509.KeyUsage).value
    require(u.digital_signature and not u.key_cert_sign and not u.crl_sign and not u.key_encipherment and not u.key_agreement,"Leaf usage")
    require(list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)==[x509.DNSName(cn)],"Exact DNS SAN")
    require(list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)==[eku],"Exact EKU")
def validate_chain(path,leaf,issuer):
    chain=x509.load_pem_x509_certificates(Path(path).read_bytes())
    require([fingerprint(c) for c in chain]==[fingerprint(leaf),fingerprint(issuer)],"Leaf+issuer chain mismatch")
def inputs(public,fresh,expired,previous,min_remaining=0):
    public,fresh,expired=map(Path,(public,fresh,expired))
    r=loadcrt(public/"root.crt");c=loadcrt(public/"pki-client.crt");i=loadcrt(public/"pki-infra.crt")
    ca_check(r,ROOT_CN,1);ca_check(c,CLIENT_CA_CN,0,r);ca_check(i,INFRA_CA_CN,0,r)
    require(len({spki(z.public_key()) for z in (r,c,i)})==3,"Independent CA certificates")
    prior=previous.get("facts",{})
    require(prior.get("public_root_sha256")==fingerprint(r) and prior.get("issuing_ca_sha256")=={"pki-client":fingerprint(c),"pki-infra":fingerprint(i)},"CA fingerprints must match Gate03 evidence")
    gw=loadcrt(fresh/"gateway.crt");cl=loadcrt(fresh/"client.crt");old=loadcrt(expired/"client.crt")
    leaf_check(gw,loadkey(fresh/"gateway.key"),i,GATEWAY,ExtendedKeyUsageOID.SERVER_AUTH,min_remaining=min_remaining)
    leaf_check(cl,loadkey(fresh/"client.key"),c,CLIENT,ExtendedKeyUsageOID.CLIENT_AUTH,min_remaining=min_remaining)
    leaf_check(old,loadkey(expired/"client.key"),c,CLIENT,ExtendedKeyUsageOID.CLIENT_AUTH,expired=True)
    validate_chain(fresh/"gateway-chain.crt",gw,i);validate_chain(fresh/"client-chain.crt",cl,c);validate_chain(expired/"client-chain.crt",old,c)
    require(len({spki(z.public_key()) for z in (gw,cl,old)})==3 and cl.serial_number!=old.serial_number,"Separate fresh and expired keys/serials")
    return {"root":r,"client_ca":c,"infra_ca":i,"gateway":gw,"client":cl,"expired":old}
def nginx_config(certs):
    path=ROOT/"kubernetes/nginx.conf.template"
    content=path.read_text()
    require(content.count("__CLIENT_SERIAL__")==1,"Expected exact serial placeholder")
    return content.replace("__CLIENT_SERIAL__",serial_hex(certs["client"]))
