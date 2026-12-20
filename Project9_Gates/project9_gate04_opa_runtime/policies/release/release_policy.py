#!/usr/bin/env python3
"""Gate 04 immutable policy release builder. Requires the approved local OPA v1 CLI."""
from __future__ import annotations
import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate04-opa-runtime"))
from gate04_common import *
from opa_credentials import read_token
sys.path.pop(0)

def canonical(o):
    return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True)

def release_data(cfg,token):
    raw={n:(ROOT/"policies/rego"/n).read_text(encoding="utf-8") for n in SOURCE_RULES}
    data=json.loads((ROOT/"policies/data/bootstrap.json").read_text())
    if data!={"kingdoms_bootstrap":{"schema_version":"1","stage":"gate04-bootstrap-deny-all"}}:
        raise g1.CheckError("Unexpected bootstrap data; Gate 05/06 require a separate approved release step")
    data["runtime_api"]={"token_sha256":sha(token.encode())}
    data["release"]={"stage":"gate04-bootstrap-deny-all","opa_version":cfg["opa_version"],"schema_version":"1"}
    rev="sha256:"+sha(canonical({"rules":raw,"data":data}).encode())
    data["release"]["revision"]=rev
    raw["data.json"]=canonical(data)+"\n"
    return rev,raw

def manifest_name(revision):
    return "opa-policy-"+revision.removeprefix("sha256:")[:24]

def run_opa(path,expected_version,cli="opa"):
    def run(args):
        try: r=subprocess.run([cli,*map(str,args)],capture_output=True,text=True,timeout=60,check=False)
        except (OSError,subprocess.TimeoutExpired): raise g1.CheckError("Approved local OPA CLI unavailable or timed out") from None
        if r.returncode!=0: raise g1.CheckError("OPA CLI validation failed; inspect local source using approved opa check/test") 
        return r.stdout
    version=run(["version"])
    match=re.search(r"^Version:\s*(\S+)\s*$",version,re.M)
    if not match or match.group(1)!=expected_version: raise g1.CheckError("Local OPA version differs from approved pin")
    run(["check","--strict",path])
    # Tests are separate from the deployable release.
    run(["test",path,*[ROOT/"tests/policy"/n for n in TEST_FILES]])

def build(cfg,token,output,cli="opa"):
    if output.exists(): raise FileExistsError("Use a fresh release directory")
    rev,raw=release_data(cfg,token)
    # Never write real token into build artifact; only a SHA-256 digest of high-entropy secret.
    with tempfile.TemporaryDirectory() as tmp:
        directory=Path(tmp)
        for name,value in raw.items(): (directory/name).write_text(value,encoding="utf-8")
        run_opa(directory,cfg["opa_version"],cli)
    output.mkdir(parents=True,exist_ok=False)
    for name,value in raw.items(): (output/name).write_text(value,encoding="utf-8")
    metadata={"revision":rev,"configmap_name":manifest_name(rev),"stage":"gate04-bootstrap-deny-all",
              "opa_version":cfg["opa_version"],"opa_image":cfg["opa_image"],"source_file_sha256":{n:sha(v.encode()) for n,v in raw.items()},
              "tests_sha256":{n:sha((ROOT/"tests/policy"/n).read_bytes()) for n in TEST_FILES},
              "local_opa_check_and_test":"PASS"}
    (output/"release-metadata.json").write_text(json.dumps(metadata,indent=2)+"\n")
    return metadata

def load_release(cfg,token,path):
    rev,raw=release_data(cfg,token)
    meta=json.loads((path/"release-metadata.json").read_text())
    expected={"revision":rev,"configmap_name":manifest_name(rev),"stage":"gate04-bootstrap-deny-all",
              "opa_version":cfg["opa_version"],"opa_image":cfg["opa_image"],"source_file_sha256":{n:sha(v.encode()) for n,v in raw.items()},
              "tests_sha256":{n:sha((ROOT/"tests/policy"/n).read_bytes()) for n in TEST_FILES},"local_opa_check_and_test":"PASS"}
    if meta!=expected or any((path/n).read_bytes()!=v.encode() for n,v in raw.items()):
        raise g1.CheckError("Release, test sources, image pin or credential binding changed; rebuild and review")
    return meta,raw

def main():
    p=argparse.ArgumentParser(description=__doc__); cli_args(p)
    p.add_argument("--output",type=Path,default=ROOT/"build/gate04/release")
    p.add_argument("--opa-cli",default="opa")
    a=p.parse_args()
    try:
        lab,p2,p3,cfg=read_cli(a); prior(a.evidence_dir,lab,p2,p3,cfg)
        m=build(cfg,read_token(a.token),a.output,a.opa_cli)
        print("Approved OPA CLI check/test passed; immutable release:",m["revision"])
    except (OSError,ValueError,TypeError,g1.CheckError,g1.ConfigError):
        print("Release build stopped; review the approved OPA version, file permissions, Rego tests and output directory.",file=sys.stderr); return 2
    return 0
if __name__=="__main__": sys.exit(main())
