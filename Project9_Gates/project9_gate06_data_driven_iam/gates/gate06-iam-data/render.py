#!/usr/bin/env python3
"""Render three guarded data-only transitions, and emergency Gate 05 rollback."""
from __future__ import annotations
import argparse
from uuid import uuid4
from gate06_common import *
sys.path.insert(0,str(ROOT/"policies/release"))
from release_gate06 import load6
sys.path.pop(0)

def probe_name(variant):
    if variant not in VARIANTS: raise ValueError("Unknown variant")
    return PROBE6+"-"+variant

def probe_objects6(lab,p2,release,ca,run):
    variant=release["variant"]; name=probe_name(variant)
    sa,pod=g5.r5.probe_objects5(lab,p2,release,ca,run)
    for o in (sa,pod):
        o["metadata"]["name"]=name
        o["metadata"]["labels"]["app.kubernetes.io/name"]=name
        o["metadata"]["labels"]["app.kubernetes.io/component"]="gate06-probe"
    pod["spec"]["serviceAccountName"]=name
    pod["spec"]["volumes"][0]["secret"]["secretName"]=TOKEN6
    c=pod["spec"]["containers"][0]
    c["command"]=["python","-c",PROBE6_SOURCE.read_text()]
    c["env"].append({"name":"IAM_VARIANT","value":variant})
    return sa,pod

def make_plan(lab,c4,c5,c6,release,uid,run):
    return {"probe_run_id":run,"lab_config_sha256":config_hash(lab),"gate04_config_sha256":config_hash(c4),
            "gate05_config_sha256":config_hash(c5),"gate06_config_sha256":config_hash(c6),
            "revision":release["revision"],"previous_revision":release["previous_revision"],"variant":release["variant"],
            "iam_version":release["iam_version"],"deployment_uid":uid,"probe_script_sha256":sha(PROBE6_SOURCE.read_bytes())}
def load_plan(path,lab,c4,c5,c6,release,uid):
    obj=json.loads(path.read_text())
    if not probe.canonical_uuid(obj.get("probe_run_id")) or obj!=make_plan(lab,c4,c5,c6,release,uid,obj["probe_run_id"]):
        raise g1.CheckError("Stale or tampered probe plan")
    return obj

def manifests(lab,p2,c4,c5,c6,old5,releases,uid,ca):
    prev=old5
    result={}
    for variant,(release,raw) in releases.items():
        run=str(uuid4())
        cm=g4.renderer.runtime_objects(lab,c4,release,raw)["opa-config.yaml"]
        forward,_=g5.r5.patches(uid,prev,release)
        emergency,_=g5.r5.patches(uid,release,old5)
        sa,pod=probe_objects6(lab,p2,release,ca,run)
        result[variant]={"opa-config.yaml":cm,"deployment-cutover.json":forward,
                         "emergency-gate05-rollback.json":emergency,"gate06-probe-sa.yaml":sa,"gate06-probe.yaml":pod,
                         "plan.json":make_plan(lab,c4,c5,c6,release,uid,run)}
        prev=release
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__); args6(p)
    p.add_argument("--output",type=Path,default=ROOT/"build/gate06/manifests")
    a=p.parse_args()
    try:
        lab,p2,p3,c4,c5,c6=configs6(a)
        _,old5,raw5,accepted,_=chain(a,lab,p2,p3,c4,c5,c6)
        releases=load6(c4,c5,c6,old5,raw5,a.release_dir)
        allfiles=manifests(lab,p2,c4,c5,c6,old5,releases,accepted["object_uids"]["deployment"],ca_path(c4).read_text())
        a.output.mkdir(parents=True,exist_ok=False)
        for variant,files in allfiles.items():
            path=a.output/variant; path.mkdir()
            for name,obj in files.items(): (path/name).write_text(json.dumps(obj,indent=2)+"\n")
        print("Rendered baseline, revoked and restored releases and guarded emergency rollback; no cluster changes.")
    except (OSError,ValueError,TypeError,KeyError,g1.CheckError,g1.ConfigError):
        print("Render stopped; review release chain and approved config.",file=sys.stderr); return 2
    return 0
if __name__=="__main__": sys.exit(main())
