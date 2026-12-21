#!/usr/bin/env python3
"""One-time, operator-only PKI/AppRole enrollment. Never prints secret IDs or tokens."""
import argparse,sys,json
from pathlib import Path
from getpass import getpass
BASE=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(BASE/n) for n in ("gate03/scripts","gate04/scripts","gate06/scripts","gate02/src")]
from bao_api import Bao,BaoError,public_inputs
from pki_contracts import Profile,role,policy,write_new,CLIENT_CA_CN,ExtendedKeyUsageOID,require,fingerprint,read_cert
from gate03_common import previous_report
from rotation_contracts import ACTORS,AUTH_MOUNT,TTL_SECONDS,check_crl,CRL_PATH
def profile(actor):
    _,san,role_name=ACTORS[actor]
    return Profile("pki-client",role_name,san,CLIENT_CA_CN,ExtendedKeyUsageOID.CLIENT_AUTH)
def duration(v):
    if isinstance(v,int):return v
    if v.isdigit():return int(v)
    if v.endswith("s") and v[:-1].isdigit():return int(v[:-1])
    if v.endswith("m") and v[:-1].isdigit():return int(v[:-1])*60
    if v=="7m0s":return 420
    if v=="1m0s":return 60
    if v=="45m0s":return 2700
    raise ValueError("Duration")
def assert_role(desired,actual):
    for k,v in desired.items():
        got=actual.get(k)
        if k in ("ttl","max_ttl","not_before_duration","secret_id_ttl","token_ttl","token_max_ttl","token_explicit_max_ttl"):
            require(duration(got)==duration(v),"TTL differs")
        elif v==[]:require(got in (None,[], ""),"Role list differs")
        else:require(got==v,"Role differs: "+k)
def setup(bao,out,issuer):
    # Refuse existing auth mount to avoid silently replacing another lab's credentials.
    mounts=bao.get("sys/auth");require(AUTH_MOUNT+"/" not in (mounts.get("data") or mounts),"Existing Gate08 AppRole mount; review cleanup")
    for actor in ACTORS:
        p=profile(actor)
        for path in (p.mount+"/roles/"+p.role,"sys/policies/acl/"+p.policy):
            try:bao.get(path)
            except BaoError as exc:
                require(exc.code==404,"Unexpected PKI check status");continue
            raise ValueError("Existing Gate08 PKI role/ACL")
    require(fingerprint(read_cert_inline(bao.get("pki-client/issuer/default")["data"]["certificate"]))==fingerprint(issuer),"Default issuer drift")
    require(bao.get("pki-client/crl/rotate")["data"]["success"] is True,"CRL generation")
    resp=bao.client.get(CRL_PATH);resp.raise_for_status();check_crl(resp.content,issuer)
    bao.post("sys/auth/"+AUTH_MOUNT,{"type":"approle","description":"Project10 Gate08 temporary independent enrollment"})
    for actor in ACTORS:
        p=profile(actor);rp=p.mount+"/roles/"+p.role;ap="sys/policies/acl/"+p.policy
        desired={**role(p),"ttl":"7m","max_ttl":"7m","generate_lease":False}
        bao.post(rp,desired);actual=bao.get(rp)["data"];assert_role(desired,actual)
        require(not actual.get("ext_key_usage") and not actual.get("ext_key_usage_oids") and actual.get("issuer_ref","default")=="default","Unexpected profile")
        bao.post(ap,{"policy":policy(p)});require(bao.get(ap)["data"]["policy"].strip()==policy(p).strip(),"ACL mismatch")
        ar="auth/"+AUTH_MOUNT+"/role/"+p.role
        spec={"bind_secret_id":True,"secret_id_ttl":"45m","secret_id_num_uses":16,
              "token_policies":[p.policy],"token_no_default_policy":True,"token_ttl":"60s","token_max_ttl":"60s",
              "token_explicit_max_ttl":"60s","token_num_uses":1,"token_type":"service"}
        bao.post(ar,spec);assert_role(spec,bao.get(ar)["data"])
        role_id=bao.get(ar+"/role-id")["data"]["role_id"]
        sid=bao.post(ar+"/secret-id",{})["data"]
        require(0<sid["secret_id_ttl"]<=2700 and sid["secret_id_num_uses"]==16,"SecretID limits")
        write_new(out/(actor+".json"),json.dumps({"role_id":role_id,"secret_id":sid["secret_id"]}).encode())
        write_new(out/(actor+"-accessor.json"),json.dumps({"secret_id_accessor":sid["secret_id_accessor"]}).encode())
        print(actor,"exact short-lived role created",flush=True)
def read_cert_inline(s):
    from cryptography import x509
    return x509.load_pem_x509_certificate(s.encode())
def main():
    p=argparse.ArgumentParser()
    for n in ("gate03-config","gate03-report","public","bootstrap-ca","listener-cert","output"):p.add_argument("--"+n,required=True)
    a=p.parse_args();_,prior=previous_report(a.gate03_report,"03",a.gate03_config)
    root,issuers=public_inputs(a.public)
    require(prior["facts"]["public_root_sha256"]==fingerprint(root) and prior["facts"]["issuing_ca_sha256"]=={m:fingerprint(c) for m,c in issuers.items()},"Gate03 trust")
    out=Path(a.output);require(not out.exists(),"New private path required")
    require(input("Type CONFIGURE-GATE08 to create temporary lab-only PKI/AppRole roles: ")=="CONFIGURE-GATE08","Cancelled")
    out.mkdir(mode=0o700,parents=True)
    with Bao(a.bootstrap_ca,a.listener_cert,getpass("OpenBao operator token: ")) as bao:
        bao.health();setup(bao,out,issuers["pki-client"])
if __name__=="__main__":
    try:main()
    except Exception as exc:print("Enrollment blocked:",type(exc).__name__,file=sys.stderr);sys.exit(1)
