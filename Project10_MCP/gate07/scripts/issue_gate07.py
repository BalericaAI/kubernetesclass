#!/usr/bin/env python3
"""Operator-only CSR issuance. No credential printed or persisted beyond requested leaves."""
import argparse,sys
from pathlib import Path
from getpass import getpass
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"gate03/scripts"))
from bao_api import Bao, BaoError, public_inputs, issue, safe_token
from pki_contracts import (Profile,CLIENT,SERVER,INFRA_CA_CN,ExtendedKeyUsageOID,role,policy,
                           fingerprint,write_key,write_new,cert_bytes,require)
from gate03_common import previous_report
from validate_gate03 import role_matches
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'gate05/scripts'))
from upstream_contracts import UPSTREAM,MCP_HOST
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"gate06/scripts"))
from oauth_contracts import KC_HOST,OTHER
from pki_contracts import CLIENT_CA_CN
OPA=Profile("pki-infra","gate07-opa","opa-pdp.p10-policy-system.svc.cluster.local",INFRA_CA_CN,ExtendedKeyUsageOID.SERVER_AUTH)
PDP=Profile("pki-infra","gate07-pdp-client","mcp-policy-client.p10-mcp.svc.cluster.local",INFRA_CA_CN,ExtendedKeyUsageOID.CLIENT_AUTH)
EXTRA=Profile("pki-client","gate07-other-agent",OTHER,CLIENT_CA_CN,ExtendedKeyUsageOID.CLIENT_AUTH)
UP=Profile("pki-infra","gate05-upstream-client",UPSTREAM,INFRA_CA_CN,ExtendedKeyUsageOID.CLIENT_AUTH)
MCP=Profile("pki-infra","gate05-mcp-server",MCP_HOST,INFRA_CA_CN,ExtendedKeyUsageOID.SERVER_AUTH)
KC=Profile("pki-infra","gate06-keycloak",KC_HOST,INFRA_CA_CN,ExtendedKeyUsageOID.SERVER_AUTH)
def main():
    p=argparse.ArgumentParser()
    for n in ("gate03-config","gate03-report","public","bootstrap-ca","listener-cert","output"):p.add_argument("--"+n,required=True)
    a=p.parse_args()
    _,prior=previous_report(a.gate03_report,"03",a.gate03_config)
    root,issuers=public_inputs(a.public)
    require(prior["facts"]["public_root_sha256"]==fingerprint(root) and prior["facts"]["issuing_ca_sha256"]=={m:fingerprint(c) for m,c in issuers.items()},"Trust differs from Gate03")
    out=Path(a.output);require(not out.exists(),"New private directory required")
    require(input("Type ISSUE-GATE07 to create review exact PKI roles and issue nine lab leaves: ")=="ISSUE-GATE07","Cancelled")
    out.mkdir(parents=True,mode=0o700)
    with Bao(a.bootstrap_ca,a.listener_cert,getpass("OpenBao authorized operator token: ")) as bao:
        bao.health()
        for prof in (UP,MCP,KC,OPA,PDP,EXTRA):
            rp=prof.mount+"/roles/"+prof.role;ap="sys/policies/acl/"+prof.policy
            try:existing=bao.get(rp)["data"]
            except BaoError as exc:
                if exc.code!=404:raise
                bao.post(rp,role(prof));existing=bao.get(rp)["data"]
            require(role_matches(prof,existing),"Existing role differs")
            try:existing=bao.get(ap)["data"]["policy"]
            except BaoError as exc:
                if exc.code!=404:raise
                bao.post(ap,{"policy":policy(prof)});existing=bao.get(ap)["data"]["policy"]
            require(existing.strip()==policy(prof).strip(),"Existing ACL differs")
        for slug,prof in (("client",CLIENT),("gateway",SERVER),("upstream-client",UP),("mcp-server",MCP),("other-peer",UP),("keycloak",KC),("other-client",EXTRA),("opa",OPA),("pdp-client",PDP)):
            with safe_token(bao,prof) as token:
                key,crt=issue(bao,prof,token,issuers[prof.mount])
            write_key(out/(slug+".key"),key)
            write_new(out/(slug+".crt"),cert_bytes(crt))
            write_new(out/(slug+"-chain.crt"),cert_bytes(crt)+cert_bytes(issuers[prof.mount]))
            print(slug,"issued; SHA256",fingerprint(crt))
    print("Nine separate short-lived leaf pairs issued; operator tokens revoked.")
if __name__=="__main__":
    try:main()
    except Exception as exc:
        print("Issuance stopped:",type(exc).__name__,"Review operator logs; do not reuse partial output.",file=sys.stderr);sys.exit(1)
