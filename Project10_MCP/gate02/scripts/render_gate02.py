#!/usr/bin/env python3
import argparse
from gate02_common import gate01_guard,groups,load_settings,render

def main():
    p=argparse.ArgumentParser()
    for a in ("gate01-dir","gate01-config","gate01-report","config","output"):
        p.add_argument("--"+a,required=True)
    a=p.parse_args()
    checks=[]
    try:
        g1,_,_,facts=gate01_guard(a.gate01_dir,a.gate01_config,a.gate01_report,checks)
        if not all(c["status"]=="PASS" for c in checks):
            raise ValueError("Gate 01 preflight did not pass")
        cfg,_=load_settings(a.config,g1)
        # Exact original baseline: require Gate 01 probe cleanup and no old exceptions.
        from validate_gate01 import baseline
        baseline(g1,checks,{},live=False)
        if not all(c["status"]=="PASS" for c in checks):
            raise ValueError("Original Gate 01 baseline must pass; clean up old probe/gate resources")
        from validate_gate01 import cmd_json
        receipt=cmd_json(["gcloud","artifacts","docker","images","describe",cfg.image,"--project",g1.project,"--format=json"])
        if not receipt:raise ValueError("Gate 02 image unavailable")
        render(groups(cfg,g1),a.output)
        print("Rendered six manifest groups. Inspect them before applying.")
        return 0
    except Exception as exc:
        for c in checks:print(c["status"],c["check"],c["detail"])
        print("Render blocked:",type(exc).__name__,"- review previous Gate evidence, preflight, configuration and image.")
        return 1
if __name__=="__main__":
    raise SystemExit(main())
