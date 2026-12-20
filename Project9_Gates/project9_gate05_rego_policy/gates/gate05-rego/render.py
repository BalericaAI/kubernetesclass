#!/usr/bin/env python3
"""Render only immutable successor CM, guarded cutover/reversal and disposable probe."""
from __future__ import annotations
import argparse
import sys
from uuid import uuid4
from gate05_common import *
sys.path.insert(0,str(ROOT/"policies/release"))
from release_gate05 import load5
sys.path.pop(0)
def patches(uid,old,new):
    base="/spec/template/spec/volumes/0/"
    anno="/spec/template/metadata/annotations/daneel.lab~1policy-revision"
    def change(a,b):
        return [{"op":"test","path":"/metadata/uid","value":uid},
                {"op":"test","path":base+"name","value":"policy"},
                {"op":"test","path":base+"configMap/name","value":a["configmap_name"]},
                {"op":"test","path":anno,"value":a["revision"]},
                {"op":"replace","path":base+"configMap/name","value":b["configmap_name"]},
                {"op":"replace","path":anno,"value":b["revision"]}]
    return change(old,new),change(new,old)

def probe_objects5(lab,p2,new,ca,run):
    objects=g4.renderer.probe_objects(lab,p2,new,ca,run)
    sa,pod=objects["gate04-opa-probe-sa.yaml"],objects["gate04-opa-probe.yaml"]
    for o in (sa,pod):
        o["metadata"]["name"]=PROBE5
        o["metadata"]["labels"]["app.kubernetes.io/name"]=PROBE5
        o["metadata"]["labels"]["app.kubernetes.io/component"]="gate05-probe"
    pod["spec"]["serviceAccountName"]=PROBE5
    pod["spec"]["volumes"][0]["secret"]["secretName"]=TOKEN5
    pod["spec"]["containers"][0]["command"]=["python","-c",PROBE5_SOURCE.read_text()]
    return sa,pod

def make_plan(lab,c4,c5,new,uid,run):
    return {"probe_run_id":run,"lab_config_sha256":config_hash(lab),"gate04_config_sha256":config_hash(c4),
            "gate05_config_sha256":config_hash(c5),"revision":new["revision"],"previous_revision":new["previous_revision"],
            "deployment_uid":uid,"probe_script_sha256":sha(PROBE5_SOURCE.read_bytes())}

def load_plan(path,lab,c4,c5,new,uid):
    obj=json.loads(path.read_text())
    if not probe.canonical_uuid(obj.get("probe_run_id")) or obj!=make_plan(lab,c4,c5,new,uid,obj["probe_run_id"]):
        raise g1.CheckError("Stale or tampered probe/cutover plan")
    return obj

def main():
    p=argparse.ArgumentParser(description=__doc__); args5(p)
    p.add_argument("--output",type=Path,default=ROOT/"build/gate05/manifests")
    a=p.parse_args()
    try:
        lab,p2,p3,c4,c5=configs5(a)
        old,raw4=previous_release.load_release(c4,read_token(a.token),a.previous_release)
        accepted,_=accepted4(a.evidence_dir,lab,p2,p3,c4,c5,old)
        new,raw=load5(c4,c5,old,raw4,a.release)
        ca=ca_path(c4).read_text()
        run=str(uuid4()); uid=accepted["object_uids"]["deployment"]
        cm=g4.renderer.runtime_objects(lab,c4,new,raw)["opa-config.yaml"]
        forward,rollback=patches(uid,old,new)
        sa,pod=probe_objects5(lab,p2,new,ca,run)
        files={"opa-config.yaml":cm,"deployment-cutover.json":forward,"deployment-rollback.json":rollback,
               "gate05-probe-sa.yaml":sa,"gate05-probe.yaml":pod,"plan.json":make_plan(lab,c4,c5,new,uid,run)}
        a.output.mkdir(parents=True,exist_ok=False)
        for name,obj in files.items(): (a.output/name).write_text(json.dumps(obj,indent=2)+"\n")
        print("Rendered guarded forward/reverse patches and fresh probe; no cluster changes.")
    except (OSError,ValueError,TypeError,KeyError,g1.CheckError,g1.ConfigError):
        print("Render stopped; review source, approved evidence, CA and output.",file=sys.stderr); return 2
    return 0
if __name__=="__main__": sys.exit(main())
