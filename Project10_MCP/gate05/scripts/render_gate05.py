#!/usr/bin/env python3
import argparse
from gate05_common import *
def main():
    p=argparse.ArgumentParser();add_args(p);p.add_argument("--output",required=True);a=p.parse_args();checks=[]
    try:
        g1,g2,g4,cfg,certs,_=guard(a,checks)
        require(all(c["status"]=="PASS" for c in checks),"Preflight failed")
        manifest=objects(cfg,g1,g2,g4,certs)
        from validate_gate01 import run
        wanted=[(o["kind"],o["metadata"]["name"],o["metadata"]["namespace"]) for group in manifest.values() for o in group if o["kind"] not in ("Deployment","Service")]
        wanted += [("Secret",name,ns) for ns,name in SECRETS.values()]
        for kind,name,ns in wanted:
            r=run(["kubectl","--context",g1.context,"-n",ns,"get",kind.lower(),name,"--ignore-not-found","-o","name"])
            require(r.returncode==0 and not r.stdout.strip(),"Existing Gate05 resource; review cleanup")
        render(manifest,a.output);print("Rendered Gate05 manifest groups. No private keys or cluster changes.");return 0
    except Exception as exc:
        for c in checks:print(c["status"],c["check"],c["detail"])
        print("Render blocked:",type(exc).__name__);return 1
if __name__=="__main__":raise SystemExit(main())
