#!/usr/bin/env python3
"""Explicit operator phases. Root admin token read interactively, never written."""
import argparse
from getpass import getpass
from pathlib import Path
from pki_contracts import *
from bao_api import Bao, BaoError, public_inputs, issue, safe_token

def generate(bao,d):
    d=Path(d)
    d.mkdir(mode=0o700,parents=True,exist_ok=False)
    mounts=bao.get("sys/mounts")["data"]
    require(not any(m+"/" in mounts for m in MOUNTS),"Mount already exists; inspect partial state, do not overwrite")
    for mount,cn in MOUNTS.items():
        bao.post("sys/mounts/"+mount,{"type":"pki","config":{"max_lease_ttl":"8760h"}})
        r=bao.post(mount+"/intermediate/generate/internal",{"common_name":cn,"key_type":"ec","key_bits":384})["data"]
        require("private_key" not in r,"Unexpected key export")
        csr=x509.load_pem_x509_csr(r["csr"].encode())
        validate_csr(csr,cn)
        write_new(d/f"{mount}.csr",csr_bytes(csr))
    print("Transfer these two CSRs to the offline root ceremony. No CA keys exported.")
def configure(bao,public,csrs):
    root,issuers=public_inputs(public)
    for mount,cert in issuers.items():
        csr=read_csr(Path(csrs)/f"{mount}.csr")
        validate_csr(csr,MOUNTS[mount])
        require(spki(cert.public_key())==spki(csr.public_key()),"Signed intermediate mismatches original OpenBao CSR")
        # Expect a fresh mount (no previously configured issuing certificate).
        try:
            listing=bao.request("LIST",mount+"/issuers")
        except BaoError as exc:
            if exc.code!=404:raise
            listing={}
        require(not listing.get("data",{}).get("keys"),"Issuer already installed; inspect before continuing")
    for mount,cert in issuers.items():
        r=bao.post(mount+"/intermediate/set-signed",{"certificate":(cert_bytes(cert)+cert_bytes(root)).decode()})["data"]
        # set-signed imports public parent and intermediate. Set default to the issuer whose certificate
        # matches the signed CSR, never the public offline root.
        imported=r.get("imported_issuers",[])
        chosen=[]
        for ref in imported:
            info=bao.get(mount+"/issuer/"+ref)["data"]
            if fingerprint(x509.load_pem_x509_certificate(info["certificate"].encode()))==fingerprint(cert):
                require(bool(info.get("key_id")),"Intermediate missing internal key")
                chosen.append(ref)
        require(len(chosen)==1,"Unable to identify exactly one internal intermediate")
        bao.post(mount+"/config/issuers",{"default":chosen[0],"default_follows_latest_issuer":False})
        # Internal-only AIA/CRL URLs. CRL checking/enforcement is a later Gate.
        base="https://"+API_HOST+":8200/v1/"+mount
        bao.post(mount+"/config/urls",{"issuing_certificates":[base+"/ca"],"crl_distribution_points":[base+"/crl"]})
    for p in PROFILES.values():
        bao.post(p.mount+"/roles/"+p.role,role(p))
        bao.post("sys/policies/acl/"+p.policy,{"policy":policy(p)})
    print("Two issuing mounts, two bounded CSR roles and ACLs installed.")
def issue_pair(bao,public,d):
    root,issuers=public_inputs(public)
    d=Path(d);d.mkdir(mode=0o700,parents=True,exist_ok=False)
    for slug,p in PROFILES.items():
        with safe_token(bao,p) as token:
            k,cert=issue(bao,p,token,issuers[p.mount])
        write_key(d/f"{slug}.key",k)
        write_new(d/f"{slug}.crt",cert_bytes(cert))
        write_new(d/f"{slug}-chain.crt",cert_bytes(cert)+cert_bytes(issuers[p.mount]))
        print(slug,"serial",format(cert.serial_number,"x"),"expires",cert.not_valid_after_utc.isoformat())
    print("Keys are local only; new keys generated for each issue. Protect directory; Gate04 use within validity.")
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--bootstrap-ca",required=True);p.add_argument("--listener-cert",required=True)
    s=p.add_subparsers(dest="action",required=True)
    s.add_parser("check-listener")
    g=s.add_parser("generate");g.add_argument("--csrs",required=True)
    c=s.add_parser("configure");c.add_argument("--public",required=True);c.add_argument("--csrs",required=True)
    i=s.add_parser("issue-pair");i.add_argument("--public",required=True);i.add_argument("--output",required=True)
    a=p.parse_args()
    try:
        with Bao(a.bootstrap_ca,a.listener_cert) as bao:
            if a.action=="check-listener":
                print("Verified TLS1.3, listener SAN, offline bootstrap CA and pinned leaf.");return 0
            bao.health()
            require(input("Type PROJECT10-PKI to perform this privileged operator step: ")=="PROJECT10-PKI","Operator cancelled")
            bao.token=getpass("Authorized PKI operator/root token (not stored): ")
            require(bool(bao.token),"Token required")
            if a.action=="generate":generate(bao,a.csrs)
            elif a.action=="configure":configure(bao,a.public,a.csrs)
            else:issue_pair(bao,a.public,a.output)
    except Exception as exc:
        print("Operation stopped:",type(exc).__name__,"Inspect locally; no sensitive output.")
        return 1
    return 0
if __name__=="__main__":raise SystemExit(main())
