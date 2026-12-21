#!/usr/bin/env python3
import argparse
from gate07_common import *
def main():
    p=argparse.ArgumentParser();add_args(p);p.add_argument("--output",required=True);a=p.parse_args();checks=[]
    try:
        g1,g2,g4,cfg,prior,certs,directory,_=guard(a,checks)
        require(all(c["status"]=="PASS" for c in checks),"Preflight")
        manifest=objects(cfg,g1,g2,g4,prior,certs,directory)
        from validate_gate01 import run
        wanted={(x["kind"],x["metadata"]["name"],x["metadata"]["namespace"]) for group,xs in manifest.items() if group!="fault-malformed.json" for x in xs if x["metadata"]["name"] not in ("mcp-server","mcp-gateway","keycloak")}
        wanted|={("Secret",n,ns) for ns,n in SECRETS.values()}|{("Secret","p10-gate07-client-credentials",TEST_NS)}
        for k,n,ns in wanted:
            r=run(["kubectl","--context",g1.context,"-n",ns,"get",k.lower(),n,"--ignore-not-found","-o","name"])
            require(r.returncode==0 and not r.stdout.strip(),"Unexpected existing resource")
        render(manifest,a.output);print("Rendered public manifests; no secret material.");return 0
    except Exception as exc:
        for c in checks:print(c["status"],c["check"],c["detail"])
        print("Render blocked:",type(exc).__name__);return 1
if __name__=="__main__":raise SystemExit(main())
