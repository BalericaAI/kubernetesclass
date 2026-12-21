#!/usr/bin/env python3
"""Remove just the dedicated temporary Gate08 enrollment, not the CA or shared PKI mount."""
import argparse,sys
from pathlib import Path
from getpass import getpass
BASE=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(BASE/n) for n in ("gate03/scripts","gate04/scripts","gate06/scripts","gate02/src")]
from configure_rotation import profile
from rotation_contracts import ACTORS,AUTH_MOUNT,require
from bao_api import Bao
def main():
    p=argparse.ArgumentParser();p.add_argument("--public",required=True);p.add_argument("--listener-cert",required=True);a=p.parse_args()
    require(input("Type RETIRE-GATE08 to disable only the temporary Gate08 AppRole mount and its two signing roles/ACLs: ")=="RETIRE-GATE08","Cancelled")
    with Bao(Path(a.public)/"bootstrap-root.crt",a.listener_cert,getpass("Authorized OpenBao operator token: ")) as bao:
        bao.health()
        bao.request("DELETE","sys/auth/"+AUTH_MOUNT)
        for actor in ACTORS:
            prof=profile(actor)
            bao.request("DELETE",prof.mount+"/roles/"+prof.role)
            bao.request("DELETE","sys/policies/acl/"+prof.policy)
    print("Temporary enrollment retired. PKI issuer, existing CRL and infrastructure roles retained.")
if __name__=="__main__":
    try:main()
    except Exception as exc:print("Retirement stopped:",type(exc).__name__,file=sys.stderr);sys.exit(1)
