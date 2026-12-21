"""Gate05 public identity contract; no private data in generated configuration."""
import sys
from pathlib import Path
if not Path(__file__).with_name("gateway_contracts.py").exists():
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"gate04/scripts"))
from gateway_contracts import *
from typing import Literal
UPSTREAM="gateway-upstream.p10-mcp-gateway.svc.cluster.local"
PROFILE={
    "gateway":(GATEWAY,"infra_ca",ExtendedKeyUsageOID.SERVER_AUTH),
    "client":(CLIENT,"client_ca",ExtendedKeyUsageOID.CLIENT_AUTH),
    "upstream-client":(UPSTREAM,"infra_ca",ExtendedKeyUsageOID.CLIENT_AUTH),
    "mcp-server":(MCP_HOST,"infra_ca",ExtendedKeyUsageOID.SERVER_AUTH),
    "other-peer":(UPSTREAM,"infra_ca",ExtendedKeyUsageOID.CLIENT_AUTH),
}
GATE05=Path(__file__).resolve().parents[1]
class Gate05Settings(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    run_id:str=Field(pattern=r"^[a-f0-9]{10}$")
class Identity(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True,frozen=True)
    client_identity:Literal[CLIENT]
    client_serial:str=Field(pattern=r"^[0-9A-F]{2,64}$")
    client_cert_sha256:str=Field(pattern=r"^[a-f0-9]{64}$")
    gateway_request_id:str=Field(pattern=r"^[a-f0-9]{32}$")
HEADERS={b"x-p10-client-identity":"client_identity",b"x-p10-client-serial":"client_serial",
         b"x-p10-client-cert-sha256":"client_cert_sha256",b"x-p10-gateway-request-id":"gateway_request_id"}
def load_inputs(public,leaves,prior,min_remaining=0):
    public,leaves=Path(public),Path(leaves)
    certs={k:loadcrt(public/f) for k,f in {"root":"root.crt","client_ca":"pki-client.crt","infra_ca":"pki-infra.crt"}.items()}
    r,c,i=(certs[k] for k in ("root","client_ca","infra_ca"))
    ca_check(r,ROOT_CN,1);ca_check(c,CLIENT_CA_CN,0,r);ca_check(i,INFRA_CA_CN,0,r)
    facts=prior["facts"]
    require(facts["public_root_sha256"]==fingerprint(r) and facts["issuing_ca_sha256"]=={"pki-client":fingerprint(c),"pki-infra":fingerprint(i)},"Gate03 CA mismatch")
    for slug,(cn,ca,eku) in PROFILE.items():
        leaf=loadcrt(leaves/(slug+".crt"))
        leaf_check(leaf,loadkey(leaves/(slug+".key")),certs[ca],cn,eku,min_remaining=min_remaining)
        validate_chain(leaves/(slug+"-chain.crt"),leaf,certs[ca])
        certs[slug]=leaf
    require(len({spki(x.public_key()) for x in certs.values()})==len(certs),"All keys must be distinct")
    require(len({(x.issuer.rfc4514_string(),x.serial_number) for x in certs.values()})==len(certs),"Issuer/serial reuse")
    return certs
def public_data(certs):
    return {k+".crt":pem(v).decode() for k,v in certs.items()}
def template(certs):
    s=(GATE05/"kubernetes/nginx.conf.template").read_text()
    return s.replace("__CLIENT_SERIAL__",serial_hex(certs["client"])).replace("__CLIENT_SHA256__",fingerprint(certs["client"]))
