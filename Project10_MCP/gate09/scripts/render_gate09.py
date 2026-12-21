#!/usr/bin/env python3
"""Two-phase render: review hardening, apply gateway, then snapshot actual new endpoint before Jobs."""
import argparse
from gate09_common import *
def main():
    p=argparse.ArgumentParser();args(p);p.add_argument("--phase",choices=("hardening","probes"),required=True);p.add_argument("--output",required=True);a=p.parse_args();checks=[]
    try:
        g1,g2,cfg,facts,certs,per,op,active,upgrade,directory=load(a,checks)
        live=a.phase=="probes";prior_baseline(g1,checks,per,active if live else op,cfg,facts,live)
        require(ok(checks),"Preflight checks failed")
        require(all((certs[k].not_valid_after_utc-now()).total_seconds()>=(180 if live else 1200) for k in ACTIVE_SECRETS),"Insufficient current infrastructure certificate life")
        if not live:
            for obj in upgrade["00-config.json"]:
                m=obj["metadata"];r=run(["kubectl","--context",g1.context,"-n",m["namespace"],"get","configmap",m["name"],"--ignore-not-found","-o","name"])
                require(r.returncode==0 and not r.stdout.strip(),"Existing Gate09 operational ConfigMap; instructor recovery required")
            render(upgrade,a.output)
        else:
            # Enrollment Secret created before probe render (name-only inventory).
            snap=snapshot(g1,facts);out=groups(cfg,g1,g2,snap,certs,directory,facts)
            for objects in out.values():
                for obj in objects:
                    m=obj["metadata"];r=run(["kubectl","--context",g1.context,"-n",m["namespace"],"get",obj["kind"].lower(),m["name"],"--ignore-not-found","-o","name"])
                    require(r.returncode==0 and not r.stdout.strip(),"Existing probe object")
            render(out,a.output)
        print("Rendered reviewed public manifests; no private keys or credential values.")
        return 0
    except Exception as exc:
        for item in checks:print(item["status"],item["check"],item["detail"])
        print("Render blocked:",type(exc).__name__,str(exc) if isinstance(exc,ValueError) else "inspect locally");return 1
if __name__=="__main__":raise SystemExit(main())
