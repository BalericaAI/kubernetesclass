#!/usr/bin/env python3
"""Publish three local immutable IAM releases; writes nothing to Kubernetes or OPA."""
from __future__ import annotations
import argparse
import re
import subprocess
import tempfile
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate06-iam-data"))
from gate06_common import *
from release_policy import canonical,manifest_name

def build_chain(c4,c5,c6,old5,raw5):
    docs=sources6()
    releases={}
    previous=old5["revision"]
    for variant,doc in docs.items():
        raw={"authz.rego":SOURCE6.read_text(),"api_authz.rego":raw5["api_authz.rego"]}
        data=json.loads(raw5["data.json"])
        data["iam"]=doc
        data["release"]={"stage":"gate06-data-driven-iam","variant":variant,"schema_version":"1",
                         "opa_version":c4["opa_version"],"previous_revision":previous}
        revision="sha256:"+sha(canonical({"rules":raw,"data":data}).encode())
        data["release"]["revision"]=revision
        raw["data.json"]=canonical(data)+"\n"
        meta={"revision":revision,"configmap_name":manifest_name(revision),"stage":"gate06-data-driven-iam",
              "variant":variant,"iam_version":doc["data_version"],"iam_sha256":sha(canonical(doc).encode()),
              "previous_revision":previous,"gate05_run_id":c6["gate05_run_id"],"gate06_config_sha256":config_hash(c6),
              "gate05_config_sha256":config_hash(c5),"opa_version":c4["opa_version"],"opa_image":c4["opa_image"],
              "source_file_sha256":{n:sha(v.encode()) for n,v in raw.items()},
              "tests_sha256":{p.name:sha(p.read_bytes()) for p in (TEST6,MATRIX6,ROOT/"tests/policy/gate04_api_test.rego")},
              "local_opa_check_and_test":"PASS","mutation_tests":"PASS"}
        releases[variant]=(meta,raw)
        previous=revision
    return releases

def run_suite6(releases,version,cli):
    def call(args):
        try: return subprocess.run([cli,*map(str,args)],capture_output=True,text=True,timeout=60)
        except (OSError,subprocess.TimeoutExpired): raise g1.CheckError("Approved OPA CLI unavailable or timed out") from None
    def passed(args):
        r=call(args)
        if r.returncode!=0: raise g1.CheckError("OPA strict compile or IAM regression failed; inspect locally")
        return r.stdout
    m=re.search(r"^Version:\s*(\S+)\s*$",passed(["version"]),re.M)
    if not m or m.group(1)!=version: raise g1.CheckError("OPA CLI version differs from approved pin")
    fixtures=json.loads(MATRIX6.read_text())
    docs=sources6()
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp); deploy=root/"release"; deploy.mkdir()
        test_data=root/"test-data.json"; business=deploy/"authz.rego"
        for variant,(meta,raw) in releases.items():
            for n,value in raw.items(): (deploy/n).write_text(value)
            expected=fixtures["gate06_revoked_expected" if variant=="revoked" else "gate06_expected"]
            test_data.write_text(canonical(dict(fixtures,gate06_test_expected=expected,gate06_base_iam=docs["baseline"],
                  gate06_revoked_iam=docs["revoked"],gate06_restored_iam=docs["restored"])))
            test_args=["test","--fail-on-empty",deploy,TEST6,test_data,ROOT/"tests/policy/gate04_api_test.rego"]
            passed(["check","--strict",deploy])
            passed(test_args)
        # Baseline/restored policy source is byte-identical; mutations never leave temp.
        original=releases["restored"][1]["authz.rego"]
        for before,after in [("default allow := false","default allow := true"),
                             ("role := data.iam.bindings[input.principal][input.resource]",'role := "operator"')]:
            if original.count(before)!=1: raise g1.CheckError("Mutation fixture does not match policy")
            business.write_text(original.replace(before,after,1))
            passed(["check","--strict",deploy])
            r=call(test_args)
            if r.returncode!=2 or "FAIL" not in r.stdout+r.stderr:
                raise g1.CheckError("Regression failed to detect compiled unsafe mutation")
        business.write_text(original)

def load6(c4,c5,c6,old5,raw5,path):
    releases=build_chain(c4,c5,c6,old5,raw5)
    for variant,(meta,raw) in releases.items():
        folder=path/variant
        if json.loads((folder/"release-metadata.json").read_text())!=meta or any((folder/n).read_bytes()!=v.encode() for n,v in raw.items()):
            raise g1.CheckError("IAM release, source or review binding changed")
    return releases

def main():
    p=argparse.ArgumentParser(description=__doc__); args6(p); a=p.parse_args()
    try:
        lab,p2,p3,c4,c5,c6=configs6(a)
        _,old5,raw5,_,_=chain(a,lab,p2,p3,c4,c5,c6)
        releases=build_chain(c4,c5,c6,old5,raw5)
        run_suite6(releases,c4["opa_version"],a.opa_cli)
        a.release_dir.mkdir(parents=True,exist_ok=False)
        for variant,(meta,raw) in releases.items():
            path=a.release_dir/variant; path.mkdir()
            for n,v in raw.items(): (path/n).write_text(v)
            (path/"release-metadata.json").write_text(json.dumps(meta,indent=2)+"\n")
            print(variant,meta["revision"])
    except (OSError,ValueError,TypeError,KeyError,g1.CheckError,g1.ConfigError):
        print("Release stopped: review accepted Gate 05, strict IAM sources, pinned OPA and fresh output.",file=sys.stderr); return 2
    return 0
if __name__=="__main__": sys.exit(main())
