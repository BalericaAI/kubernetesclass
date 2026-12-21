#!/usr/bin/env python3
"""Offline CA ceremony. Only CSRs and public certs cross the offline boundary."""
import argparse
from getpass import getpass
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
from pki_contracts import *

def create_roots(directory):
    d=Path(directory)
    d.mkdir(mode=0o700,parents=True,exist_ok=False)
    for slug,cn,pathlen,days in (("root",ROOT_CN,1,3650),("bootstrap-root",BOOT_ROOT_CN,0,30)):
        passphrase=getpass(f"New passphrase for {slug} (12+ characters): ")
        require(len(passphrase)>=12,"Passphrase too short")
        require(passphrase==getpass("Repeat passphrase: "),"Passphrases differ")
        k=key();r=build_cert(name(cn),k.public_key(),name(cn),k,days=days,ca=True,pathlen=pathlen)
        write_key(d/f"{slug}.key",k,passphrase.encode())
        write_new(d/f"{slug}.crt",cert_bytes(r))
        print(slug,"public SHA256:",fingerprint(r))
def root_pair(directory,slug):
    d=Path(directory);k=load_key(d/f"{slug}.key",getpass(f"{slug} passphrase: ").encode())
    r=read_cert(d/f"{slug}.crt")
    require(spki(r.public_key())==spki(k.public_key()),"Root key mismatch")
    check_ca(r,ROOT_CN if slug=="root" else BOOT_ROOT_CN,1 if slug=="root" else 0)
    return k,r
def listener_csr(directory):
    d=Path(directory);d.mkdir(mode=0o700,parents=True,exist_ok=False)
    k=key();write_key(d/"listener.key",k)
    write_new(d/"listener.csr",csr_bytes(make_csr(k,API_HOST,listener_sans())))
    print("Transfer listener.csr only to offline host.")
def sign_listener(offline,csr_file,output):
    csr=read_csr(csr_file);validate_csr(csr,API_HOST)
    # Never copy requested extensions. Fixed certificate profile.
    k,r=root_pair(offline,"bootstrap-root")
    cert=build_cert(name(API_HOST),csr.public_key(),r.subject,k,seconds=86400,
                    sans=listener_sans(),eku=ExtendedKeyUsageOID.SERVER_AUTH)
    require(cert.not_valid_after_utc<=r.not_valid_after_utc,"Bootstrap CA near expiry")
    write_new(output,cert_bytes(cert));print("Listener public SHA256:",fingerprint(cert))
def sign_issuers(offline,csrs,output):
    k,r=root_pair(offline,"root")
    for mount,cn in MOUNTS.items():
        csr=read_csr(Path(csrs)/f"{mount}.csr");validate_csr(csr,cn)
        cert=build_cert(name(cn),csr.public_key(),r.subject,k,days=365,ca=True,pathlen=0)
        check_ca(cert,cn,0,r)
        write_new(Path(output)/f"{mount}.crt",cert_bytes(cert))
        print(mount,"public SHA256:",fingerprint(cert))
def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest="action",required=True)
    for cmd,params in [("init-roots",["directory"]),("listener-csr",["directory"]),
                       ("sign-listener",["offline","csr_file","output"]),
                       ("sign-issuers",["offline","csrs","output"])]:
        q=sub.add_parser(cmd)
        for n in params:q.add_argument(n)
    a=p.parse_args()
    try:
        if a.action=="init-roots":create_roots(a.directory)
        elif a.action=="listener-csr":listener_csr(a.directory)
        elif a.action=="sign-listener":sign_listener(a.offline,a.csr_file,a.output)
        else:sign_issuers(a.offline,a.csrs,a.output)
    except Exception as exc:
        print("Ceremony stopped:",type(exc).__name__,"— inspect locally; never share private files.")
        return 1
    return 0
if __name__=="__main__":raise SystemExit(main())
