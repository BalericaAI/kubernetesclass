"""Gate08 runtime PKI contracts (no AI, no caller-selected issuance role)."""
import asyncio,hashlib,json,ssl
from pathlib import Path
from urllib.parse import unquote_to_bytes
from datetime import datetime,timezone
from typing import Literal
import httpx
import sys
if not Path(__file__).with_name("gateway_contracts.py").exists():
    sys.path[:0]=[str(Path(__file__).resolve().parents[2]/n) for n in ("gate04/scripts","gate06/scripts","gate02/src")]
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID,NameOID,ExtensionOID
from pydantic import BaseModel,ConfigDict,Field
from gateway_contracts import CLIENT,CLIENT_CA_CN,serial_hex,name,p384,spki,fingerprint,require,now,loadcrt,ca_check,ROOT_CN
from oauth_contracts import OTHER
BAO_HOST="openbao.p10-pki.svc.cluster.local"
BAO_URL="https://"+BAO_HOST+":8200"
CRL_PATH="/v1/pki-client/issuer/default/crl/der"
AUTH_MOUNT="gate08-approle"
ROTATE_SECONDS=300
TTL_SECONDS=420
ACTORS={"falcon":("p10-agent",CLIENT,"gate08-falcon"),"lindworm":("p10-other",OTHER,"gate08-lindworm")}
LIMIT=512*1024
class Enrollment(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    role_id:str=Field(min_length=1,max_length=256)
    secret_id:str=Field(min_length=1,max_length=256)
def digest_spki(cert):return hashlib.sha256(spki(cert.public_key())).hexdigest()
def facts(cert):
    return {"serial":serial_hex(cert),"cert_sha256":fingerprint(cert),"spki_sha256":digest_spki(cert),
            "not_before":cert.not_valid_before_utc.isoformat(),"not_after":cert.not_valid_after_utc.isoformat()}
def pem(cert):return cert.public_bytes(serialization.Encoding.PEM)
def check_edge(cert,issuer,san,key=None,at=None):
    at=at or now()
    require(san in {CLIENT,OTHER},"Unknown edge identity")
    require(cert.subject==name(san) and p384(cert.public_key()),"Edge profile")
    cert.verify_directly_issued_by(issuer)
    require(issuer.not_valid_before_utc<=cert.not_valid_before_utc<=at<cert.not_valid_after_utc<=issuer.not_valid_after_utc,"Edge validity")
    # OpenBao backdates by 30 seconds. 7 minute maximum forward lifetime (allow clock rounding).
    duration=(cert.not_valid_after_utc-cert.not_valid_before_utc).total_seconds()
    require(415<=duration<=455 and (cert.not_valid_after_utc-at).total_seconds()<=425,"Edge TTL profile")
    require(cert.extensions.get_extension_for_class(x509.BasicConstraints).value==x509.BasicConstraints(False,None),"Not a leaf")
    u=cert.extensions.get_extension_for_class(x509.KeyUsage).value
    require(u.digital_signature and not any((u.key_cert_sign,u.crl_sign,u.key_encipherment,u.key_agreement,u.data_encipherment)),"Edge key usage")
    require(list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)==[x509.DNSName(san)],"Exact SAN")
    require(list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)==[ExtendedKeyUsageOID.CLIENT_AUTH],"Exact client EKU")
    if key is not None:require(spki(key.public_key())==spki(cert.public_key()),"Key does not match")
    return cert
def decode_edge(value):
    require(len(value)<=8192,"Certificate header limit")
    data=unquote_to_bytes(value)
    certs=x509.load_pem_x509_certificates(data)
    require(len(certs)==1 and data.strip()==pem(certs[0]).strip(),"Exactly one canonical leaf")
    return certs[0]
def check_crl(data,issuer,at=None):
    at=at or now();crl=x509.load_der_x509_crl(data)
    require(crl.issuer==issuer.subject and crl.is_signature_valid(issuer.public_key()),"CRL signature")
    require(crl.last_update_utc<=at and crl.next_update_utc is not None and at<crl.next_update_utc,"CRL time")
    # Full issuer CRL only; reject delta/distribution partitions and unknown critical extensions.
    for ext in crl.extensions:
        require(ext.oid not in (ExtensionOID.DELTA_CRL_INDICATOR,ExtensionOID.ISSUING_DISTRIBUTION_POINT) and not ext.critical,"Unsupported CRL extension")
    return crl
def bao_context(root):
    ctx=ssl.create_default_context(cafile=str(root));ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    return ctx
async def fetch_crl(ctx,issuer,transport=None):
    # Fixed private TLS URL; no redirect, HTTP fallback, cache or model decision.
    async with asyncio.timeout(4):
        async with httpx.AsyncClient(verify=ctx,trust_env=False,follow_redirects=False,timeout=httpx.Timeout(3,connect=2),transport=transport) as c:
            async with c.stream("GET",BAO_URL+CRL_PATH,headers={"Cache-Control":"no-cache"}) as r:
                r.raise_for_status();body=bytearray()
                async for item in r.aiter_bytes():
                    require(len(body)+len(item)<=LIMIT,"CRL size");body.extend(item)
            return check_crl(bytes(body),issuer)
class EdgeRejected(Exception):
    def __init__(self,reason,status=403):self.reason=reason;self.status=status;super().__init__(reason)
async def approve_edge(cert,issuer,san,ctx,transport=None):
    try:check_edge(cert,issuer,san)
    except Exception:raise EdgeRejected("invalid_edge_certificate") from None
    try:crl=await fetch_crl(ctx,issuer,transport)
    except Exception:raise EdgeRejected("revocation_status_unavailable",503) from None
    if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:raise EdgeRejected("certificate_revoked")
    try:check_edge(cert,issuer,san) # recheck after bounded CRL request
    except Exception:raise EdgeRejected("invalid_edge_certificate") from None
    return crl
