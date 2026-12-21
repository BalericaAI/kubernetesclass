#!/usr/bin/env python3
from gate10_common import *
def main():
    p=argparse.ArgumentParser();options(p);p.add_argument("--phase",choices=("refresh","probes"),required=True);p.add_argument("--output",required=True);a=p.parse_args();checks=[]
    try:
        g1,g2,cfg,facts,certs,per,prior,post,refresh,directory,h9=state(a,checks)
        live=a.phase=="probes";inspect(g1,checks,per,post if live else prior,live)
        lifetime(certs,360 if live else 1200)
        if live:
            manifest=probes(cfg,g1,g2,g9.snapshot(g1,facts),certs,directory,facts)
            fresh_names(g1,[x for v in manifest.values() for x in v]);render(manifest,a.output)
        else:
            fresh_names(g1,refresh["00-config.json"]);render(refresh,a.output)
        print("Rendered public manifests; no secrets or policy changes.")
        return 0
    except Exception as exc:print("Render blocked:",type(exc).__name__,str(exc) if isinstance(exc,ValueError) else "inspect locally");return 1
if __name__=="__main__":raise SystemExit(main())
