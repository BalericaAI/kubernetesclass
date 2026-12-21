#!/usr/bin/env python3
import argparse
from gate03_common import *
from pki_contracts import *

def main():
    p=argparse.ArgumentParser();add_args(p)
    p.add_argument("--output",required=True)
    p.add_argument("--listener-dir",required=True);p.add_argument("--bootstrap-ca",required=True)
    a=p.parse_args();checks=[]
    try:
        g1,cfg,_=guard(a,checks)
        require(all(c["status"]=="PASS" for c in checks),"Prior baseline preflight failed")
        d=Path(a.listener_dir)
        boot=read_cert(a.bootstrap_ca);check_ca(boot,BOOT_ROOT_CN,0)
        check_leaf(read_cert(d/"listener.crt"),boot,load_key(d/"listener.key"),API_HOST,listener_sans(),
                   ExtendedKeyUsageOID.SERVER_AUTH,86400)
        # Avoid overwriting an existing issuer or PVC. A previously initialized cluster is never reinitialized.
        from validate_gate01 import kget,run
        for kind,name in (("deployment","openbao"),("service","openbao"),("configmap","openbao-config"),("pvc","openbao-data"),("secret","openbao-listener-tls")):
            r=run(["kubectl","--context",g1.context,"-n",NS,"get",kind,name,"--ignore-not-found","-o","name"])
            require(r.returncode==0 and not r.stdout.strip(),"OpenBao object exists or cannot be inspected; stop")
        render(objects(cfg),a.output)
        print("Rendered three groups; no Kubernetes writes. Review, then create the listener TLS Secret manually.")
        return 0
    except Exception as exc:
        for c in checks:print(c["status"],c["check"],c["detail"])
        print("Render blocked:",type(exc).__name__,"review configuration, previous reports and existing resources")
        return 1
if __name__=="__main__":raise SystemExit(main())
