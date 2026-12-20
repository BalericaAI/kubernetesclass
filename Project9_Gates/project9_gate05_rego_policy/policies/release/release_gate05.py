#!/usr/bin/env python3
"""Build a reviewed successor of Gate 04; local only, no management API writes."""
from __future__ import annotations
import argparse
import subprocess
import tempfile
import re
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate05-rego"))
from gate05_common import *
from release_policy import canonical, manifest_name

def successor(c4,c5,old,raw4):
    raw={"authz.rego":SOURCE5.read_text(),"api_authz.rego":raw4["api_authz.rego"]}
    data=json.loads(raw4["data.json"])
    data["release"]={"stage":STAGE5,"schema_version":"1","opa_version":c4["opa_version"],"previous_revision":old["revision"]}
    rev="sha256:"+sha(canonical({"rules":raw,"data":data}).encode())
    data["release"]["revision"]=rev
    raw["data.json"]=canonical(data)+"\n"
    tests=[TEST5,MATRIX5,ROOT/"tests/policy/gate04_api_test.rego"]
    meta={"revision":rev,"configmap_name":manifest_name(rev),"stage":STAGE5,
          "previous_revision":old["revision"],"gate04_run_id":c5["gate04_run_id"],
          "gate05_config_sha256":config_hash(c5),"opa_version":c4["opa_version"],"opa_image":c4["opa_image"],
          "source_file_sha256":{n:sha(v.encode()) for n,v in raw.items()},
          "tests_sha256":{p.name:sha(p.read_bytes()) for p in tests},
          "local_opa_check_and_test":"PASS","mutation_tests":"PASS"}
    return meta,raw

def run_suite(raw,version,cli):
    def call(args):
        try: return subprocess.run([cli,*map(str,args)],capture_output=True,text=True,timeout=60)
        except (OSError,subprocess.TimeoutExpired): raise g1.CheckError("Approved OPA CLI unavailable or timed out") from None
    def passed(args):
        r=call(args)
        if r.returncode!=0: raise g1.CheckError("OPA strict compile or regression failed; inspect locally")
        return r.stdout
    m=re.search(r"^Version:\s*(\S+)\s*$",passed(["version"]),re.M)
    if not m or m.group(1)!=version: raise g1.CheckError("OPA CLI version differs from approved pin")
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp); business=d/"authz.rego"
        for n,v in raw.items(): (d/n).write_text(v)
        test_args=["test","--fail-on-empty",d,TEST5,MATRIX5,ROOT/"tests/policy/gate04_api_test.rego"]
        passed(["check","--strict",d])
        passed(test_args)
        for before,after in [("default allow := false","default allow := true"),
                            ('"chewbacca": {"falcon": "operator"}','"chewbacca": {"falcon": "operator", "lindworm": "operator"}')]:
            source=raw["authz.rego"]
            if source.count(before)!=1: raise g1.CheckError("Mutation fixture no longer matches source; revise test")
            business.write_text(source.replace(before,after,1))
            passed(["check","--strict",d])
            result=call(test_args)
            if result.returncode!=2 or "FAIL" not in result.stdout+result.stderr:
                raise g1.CheckError("Regression suite did not detect a compiled unsafe mutation")
        business.write_text(raw["authz.rego"])

def load5(c4,c5,old,raw4,path):
    meta,raw=successor(c4,c5,old,raw4)
    if json.loads((path/"release-metadata.json").read_text())!=meta or any((path/n).read_bytes()!=v.encode() for n,v in raw.items()):
        raise g1.CheckError("Successor release, test sources or approved change binding changed")
    return meta,raw

def main():
    p=argparse.ArgumentParser(description=__doc__); args5(p); a=p.parse_args()
    try:
        lab,p2,p3,c4,c5=configs5(a)
        old,raw4=previous_release.load_release(c4,read_token(a.token),a.previous_release)
        accepted4(a.evidence_dir,lab,p2,p3,c4,c5,old)
        meta,raw=successor(c4,c5,old,raw4)
        run_suite(raw,c4["opa_version"],a.opa_cli)
        a.release.mkdir(parents=True,exist_ok=False)
        for n,v in raw.items(): (a.release/n).write_text(v)
        (a.release/"release-metadata.json").write_text(json.dumps(meta,indent=2)+"\n")
        print("Successor tested, including unsafe mutations:",meta["revision"])
    except (OSError,ValueError,TypeError,KeyError,g1.CheckError,g1.ConfigError):
        print("Release build stopped; review accepted Gate 04, source, approved OPA and fresh output.",file=sys.stderr); return 2
    return 0
if __name__=="__main__": sys.exit(main())
