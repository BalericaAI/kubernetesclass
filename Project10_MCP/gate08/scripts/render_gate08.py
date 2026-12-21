#!/usr/bin/env python3
import argparse
from gate08_common import *
def main():
    p=argparse.ArgumentParser();add_args(p);p.add_argument("--output",required=True);a=p.parse_args();checks=[]
    try:
        g1,g2,g4,cfg,prior,g7cfg,certs,directory,_=guard(a,checks)
        require(all(c["status"]=="PASS" for c in checks),"Preflight")
        m=objects(cfg,g1,g2,g4,prior,g7cfg,certs,directory)
        from validate_gate01 import run
        wanted={(x["kind"],x["metadata"]["name"],x["metadata"]["namespace"]) for xs in m.values() for x in xs if x["metadata"]["name"] not in ("mcp-server","mcp-gateway","keycloak","opa-pdp")}
        wanted|={("Secret",n,ns) for ns,n in SECRETS.values()}|{("Secret","p10-gate08-"+actor+"-enrollment",TEST_NS) for actor in ACTORS}
        # Enrollment Secrets will be prepared after rendering; never inspect their data.
        for kind,n,ns in wanted:
            r=run(["kubectl","--context",g1.context,"-n",ns,"get",kind.lower(),n,"--ignore-not-found","-o","name"])
            require(r.returncode==0 and not r.stdout.strip(),"Existing Gate08 resource")
        render(m,a.output);print("Rendered exact public manifests; no secret values.");return 0
    except Exception as exc:
        for c in checks:print(c["status"],c["check"],c["detail"])
        print("Render blocked:",type(exc).__name__);return 1
if __name__=="__main__":raise SystemExit(main())
