#!/usr/bin/env python3
import argparse
from gate04_common import *

def main():
    p=argparse.ArgumentParser();add_args(p);p.add_argument("--output",required=True);a=p.parse_args();checks=[]
    try:
        g1,g2,cfg,certs,_=guard(a,checks)
        require(all(c["status"]=="PASS" for c in checks),"Gate04 preflight failed")
        manifest=objects(cfg,g1,g2,certs)
        from validate_gate01 import run
        wanted=[(o["kind"],o["metadata"]["name"],o["metadata"]["namespace"]) for group in manifest.values() for o in group]
        wanted += [("secret",GW_SECRET,GW_NS),("secret",CLIENT_SECRET,TEST_NS),("secret",EXPIRED_SECRET,TEST_NS)]
        for kind,name,ns in wanted:
            r=run(["kubectl","--context",g1.context,"-n",ns,"get",kind.lower(),name,"--ignore-not-found","-o","name"])
            require(r.returncode==0 and not r.stdout.strip(),"Existing resources; review cleanup before fresh run")
        render(manifest,a.output)
        print("Rendered six JSON manifest groups; no cluster changes or private key contents in manifests.")
        return 0
    except Exception as exc:
        for c in checks:print(c["status"],c["check"],c["detail"])
        print("Render blocked:",type(exc).__name__,"Review preflight, prior evidence, leaf validity and cleanup.")
        return 1
if __name__=="__main__":raise SystemExit(main())
