"""Gate 08 immutable source and evidence bindings. No cluster writes."""
from __future__ import annotations
import sys, argparse, json, re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate07-pep"))
from gate07_common import *
g7=module("gate07_validator_gate08",ROOT/"gates/gate07-pep/validate.py")
sys.path.insert(0,str(ROOT/"policies/release"))
from release_policy import canonical,manifest_name
sys.path.pop(0)
sys.path.insert(0,str(ROOT/"apps/pep"))
from gate08.live_probe import cases
from pep.schemas import BackendReceipt
sys.path.pop(0)
STAGE="gate08-distributed-authz"
PROBE_NAME="gate08-authz"
SECRET="pep-decision-client"
FILES8=FILES7
REGOS=ROOT/"policies/rego/gate08"
TESTS8=(ROOT/"tests/policy/gate08_envelope_test.rego",ROOT/"tests/policy/gate08_api_test.rego")
def source8():
    paths=[*sorted((ROOT/"apps/pep/gate08").glob("*.py")),ROOT/"apps/pep/Dockerfile.gate08",ROOT/"apps/pep/Dockerfile.gate08.dockerignore",ROOT/"apps/pep/gate08-requirements.txt"]
    return config_hash({"gate07_source":source_digest(),**{str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in paths}})
def args8(p):
    args7(p)
    p.add_argument("--gate08-config",type=Path,default=ROOT/"build/gate08-config.local.yaml")
    p.add_argument("--output",type=Path,default=ROOT/"build/gate08")
def configs8(a):
    base=configs7(a); lab=base[0]
    c=json.loads(a.gate08_config.read_text())
    if not isinstance(c,dict) or set(c)!={"gate07_run_id","gate07_acceptance_ref","runtime_image","probe_image","source_sha256","review_ref"}: raise g1.ConfigError("Invalid Gate 08 configuration")
    for k in c:g1.required_str(c,k)
    if not RUN_RE.fullmatch(c["gate07_run_id"]) or not c["gate07_run_id"].startswith(f"gate07-{lab['lab_id']}-"):raise g1.ConfigError("Wrong Gate 07 run")
    if not all(DIGEST_RE.fullmatch(c[k]) for k in ("runtime_image","probe_image")) or c["runtime_image"]==c["probe_image"] or c["source_sha256"]!=source8():raise g1.ConfigError("Review source and distinct immutable images")
    return (*base,c)
def prior8(a,lab,p2,p3,c4,c5,c6,c7,c8):
    rel,raw,m6,ns=accepted6(a,lab,p2,p3,c4,c5,c6,c7)
    m7=verify_run(a.evidence_dir,c8["gate07_run_id"],FILES7,g7.required("final"))
    expected={"gate":"07","phase":"final","lab_id":lab["lab_id"],"gate06_run_id":c7["gate06_run_id"],
        "lab_config_sha256":config_hash(lab),"gate07_config_sha256":config_hash(c7),"source_sha256":source_digest(),
        "pep_image":c7["pep_image"],"policy_revision":rel["revision"],"runtime_mode":"locked","locked_http_cases":32}
    if any(m7.get(k)!=v for k,v in expected.items()) or any(m7.get("namespace_uids",{}).get(k)!=v for k,v in ns.items() if k in (PEP_NS,NS,PROBE_NS)):
        raise g1.CheckError("Gate 07 final mismatch")
    if any(m7.get("opa_object_uids",{}).get(k)!=m6["object_uids"].get(k) for k in ("deployment","service","serviceaccount","configmap")):raise g1.CheckError("OPA changed")
    if not probe.canonical_uuid(m7.get("pep_pod_uid")) or any(not probe.canonical_uuid(m7.get("object_uids",{}).get(k)) for k in ("deployment","service","serviceaccount")):raise g1.CheckError("Prior PEP identifiers missing")
    return rel,raw,m6,m7,ns
def release8(old,raw):
    data=json.loads(raw["data.json"])
    rules={k:v for k,v in raw.items() if k!="data.json"}
    for name in ("decision.rego","api_envelope.rego"):rules[name]=(REGOS/name).read_text()
    data["release"]={"stage":STAGE,"schema_version":"1","opa_version":old["opa_version"],"previous_revision":old["revision"]}
    rev="sha256:"+sha(canonical({"rules":rules,"data":data}).encode())
    data["release"]["revision"]=rev
    new={**rules,"data.json":canonical(data)+"\n"}
    meta={"revision":rev,"configmap_name":manifest_name(rev),"previous_revision":old["revision"],"iam_version":old["iam_version"],
          "iam_sha256":old["iam_sha256"],"opa_version":old["opa_version"],"source_file_sha256":{k:sha(v.encode()) for k,v in new.items()}}
    return meta,new
