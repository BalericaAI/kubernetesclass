#!/usr/bin/env python3
"""Project 9 Gate 12: deterministic phased assurance, no cluster mutation."""
import argparse,sys,subprocess,re
from pathlib import Path
from schemas import Check,REQUIRED,SPEC
from reporting import write_report,verify_run
from checks.local import unit_suite
from checks.contracts import c,config12,source_fingerprint
from checks.live import Live,offline_policy

def run_check(checks,ident,fn,planned=0):
    title,invariants=SPEC[ident]
    try:
        result=fn()
        if len(result)==2:
            ok,detail=result
            status="PASS" if ok else "FAIL"
            total=planned;observed=total if ok else 0
        else:status,detail,total,observed=result
        if status=="PASS" and total!=observed:status="INCONCLUSIVE"
        x=Check(check_id=ident,title=title,invariants=invariants,status=status,detail=detail,samples_planned=total,samples_observed=observed)
    except Exception:
        # Do not print CLI stderr, raw logs, credentials, untrusted model text or tracebacks.
        x=Check(check_id=ident,title=title,invariants=invariants,status="INCONCLUSIVE",detail="Check could not establish required evidence; inspect locally",samples_planned=planned,samples_observed=0)
    checks.append(x)
    print(f"[{x.status}] {ident} {title}: {x.detail}",flush=True)
    return x.status=="PASS"

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    c.args11(p)
    p.add_argument("--phase",choices=tuple(REQUIRED))
    p.add_argument("--gate12-config",type=Path,default=c.ROOT/"build/gate12-config.local.yaml")
    p.add_argument("--confirm-lab-id");p.add_argument("--allow-exercise",action="store_true")
    p.add_argument("--previous-run");p.add_argument("--previous-manifest-sha256")
    p.add_argument("--offline-opa-version")
    p.add_argument("--verify-run");p.add_argument("--verify-manifest-sha256")
    a=p.parse_args(argv)
    if a.verify_run:
        if a.phase or not a.verify_manifest_sha256:p.error("Verification requires only --verify-run and --verify-manifest-sha256 (plus evidence directory)")
        try:
            m,r,_=verify_run(a.evidence_dir,a.verify_run,a.verify_manifest_sha256,require_pass=False)
            print("Verified report bytes and status:",m["phase"],r["status"],"; not a new live test")
            return {"PASS":0,"FAIL":1,"INCONCLUSIVE":2}[r["status"]]
        except Exception:print("Evidence verification failed",file=sys.stderr);return 2
    if not a.phase:p.error("--phase required")
    if a.phase in ("isolation","final") and (not a.allow_exercise or not a.previous_run or not a.previous_manifest_sha256):
        p.error("Exercise phases require --allow-exercise and the previously approved run and manifest digest")
    if a.phase in ("offline","preflight") and (a.previous_run or a.previous_manifest_sha256 or a.allow_exercise):
        p.error("Unexpected predecessor or exercise flag")
    checks=[];v=None;lab="offline" if a.phase=="offline" else "unverified";summary={};meta={};rows=[];snapshot=None
    def local():
        status,detail,n,ran,x=unit_suite();summary.update(x)
        if v:v.unit_summary=x
        return status,detail,n,ran
    if a.phase=="offline":
        run_check(checks,"G12-02",local)
        run_check(checks,"G12-03",lambda:offline_policy(a),1)
        meta={"source_sha256":source_fingerprint(),"local_unit_summary":summary,"previous_run":None,"previous_manifest_sha256":None}
    else:
        try:
            configs=c.configs11(a);lab=configs[0]["lab_id"]
            review=config12(a.gate12_config,configs[0],a.confirm_lab_id)
            v=Live(a,configs,review)
        except Exception:
            print("Reviewed configuration or lab confirmation unavailable; no remote commands issued",file=sys.stderr)
            run_check(checks,"G12-01",lambda:("INCONCLUSIVE","Invalid reviewed configuration or lab confirmation",0,0))
        if v:
            tasks=[("G12-01",v.accepted,0),("G12-02",local,0),("G12-03",v.policy,1),("G12-04",v.scope,0),("G12-05",v.protected,0),("G12-06",v.observer,0),
                   ("G12-07",v.edge,40 if a.phase=="isolation" else 58),("G12-08",v.direct,2),("G12-09",v.admin,9)]
            if a.phase=="isolation":tasks.append(("G12-10",v.network,20))
            tasks.extend([("G12-11",v.correlation,40 if a.phase=="isolation" else 45),("G12-12",v.stable,0)])
            if a.phase=="final":tasks.append(("G12-13",v.recover,0))
            tasks.append(("G12-14",v.prior_outage,8))
            for ident,fn,n in tasks:
                if not run_check(checks,ident,fn,n):break
            meta=v.metadata();rows=v.rows();snapshot=v.snapshot_raw
    try:
        a.evidence_dir.mkdir(parents=True,exist_ok=True)
        out,status,hash_=write_report(a.evidence_dir,lab,a.phase,checks,meta,rows,snapshot)
        print(f"Automated {a.phase}: {status}\nEvidence: {out}\nManifest SHA-256: {hash_}")
        return {"PASS":0,"FAIL":1,"INCONCLUSIVE":2}[status]
    except Exception:
        print("Could not write complete assurance evidence",file=sys.stderr);return 2
if __name__=="__main__":sys.exit(main())
