"""Gate 06 accepted evidence and prior release chain."""
from __future__ import annotations
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate05-rego"))
from gate05_common import *
g5=module("gate05_validator_gate06",ROOT/"gates/gate05-rego/validate.py")
sys.path.pop(0)
sys.path.insert(0,str(ROOT/"policies/release"))
import release_gate05 as release5
sys.path.pop(0)
from iam_schema import load_iam, approved_sequence
SOURCE6=ROOT/"policies/rego/gate06/authz.rego"
DATA6=ROOT/"policies/data/gate06"
TEST6=ROOT/"tests/policy/gate06_authz_test.rego"
MATRIX6=ROOT/"tests/policy/gate06_matrix.json"
PROBE6_SOURCE=ROOT/"tests/integration/gate06_iam_probe.py"
PROBE6="gate06-opa-service-probe"
TOKEN6="gate06-opa-probe-token"
VARIANTS=("baseline","revoked","restored")
FILES6=G4_FILES

def config6(path,lab):
    cfg=json.loads(path.read_text())
    if not isinstance(cfg,dict) or set(cfg)!={"gate05_run_id","gate05_acceptance_ref","iam_review_ref"}:
        raise g1.ConfigError("Unexpected Gate 06 config shape")
    for key in cfg: g1.required_str(cfg,key)
    if not RUN_RE.fullmatch(cfg["gate05_run_id"]) or not cfg["gate05_run_id"].startswith(f"gate05-{lab['lab_id']}-"):
        raise g1.ConfigError("Expected accepted Gate 05 final run")
    return cfg

def args6(p):
    cli_args(p)
    p.add_argument("--gate05-config",type=Path,default=ROOT/"build/gate05-config.local.yaml")
    p.add_argument("--gate06-config",type=Path,default=ROOT/"build/gate06-config.local.yaml")
    p.add_argument("--gate04-release",type=Path,default=ROOT/"build/gate04/release")
    p.add_argument("--gate05-release",type=Path,default=ROOT/"build/gate05/release")
    p.add_argument("--release-dir",type=Path,default=ROOT/"build/gate06/releases")
    p.add_argument("--opa-cli",default="opa")

def configs6(a):
    lab,p2,p3,c4=read_cli(a)
    return lab,p2,p3,c4,config5(a.gate05_config,lab),config6(a.gate06_config,lab)

def snapshot_checks(m):
    ids=m.get("object_uids",{})
    if not isinstance(ids,dict) or any(not probe.canonical_uuid(ids.get(k)) for k in ("deployment","service","serviceaccount","configmap")):
        raise g1.CheckError("Accepted object UIDs missing")
    replicas=m.get("replica_uids",{})
    if not isinstance(replicas,dict) or len(replicas)!=REPLICAS or len(set(replicas.values()))!=REPLICAS or any(not probe.canonical_uuid(x) for x in replicas.values()) or set(m.get("ready_endpoint_uids",[]))!=set(replicas.values()):
        raise g1.CheckError("Accepted replica/endpoint evidence invalid")

def accepted5(evidence,lab,p2,p3,c4,c5,c6,old4,old5):
    _,namespaces=accepted4(evidence,lab,p2,p3,c4,c5,old4)
    m=verify_run(evidence,c6["gate05_run_id"],FILES5,g5.required("final"))
    expected={"gate":"05","phase":"final","lab_id":lab["lab_id"],"gate04_run_id":c5["gate04_run_id"],
              "lab_config_sha256":config_hash(lab),"gate04_config_sha256":config_hash(c4),"gate05_config_sha256":config_hash(c5),
              "opa_version":c4["opa_version"],"opa_image":c4["opa_image"],"policy_revision":old5["revision"],
              "previous_revision":old4["revision"],"api_cases":125}
    if any(m.get(k)!=v for k,v in expected.items()) or any(m.get("namespace_uids",{}).get(k)!=namespaces[k] for k in (NS,PROBE_NS)):
        raise g1.CheckError("Gate 05 final evidence differs from approved configuration/revision")
    snapshot_checks(m)
    return m,namespaces

def sources6():
    docs=[load_iam(DATA6/name) for name in ("iam.json","iam.revoked.json","iam.restored.json")]
    approved_sequence(*docs)
    return dict(zip(VARIANTS,docs))

def chain(a,lab,p2,p3,c4,c5,c6):
    token=read_token(a.token)
    old4,raw4=previous_release.load_release(c4,token,a.gate04_release)
    old5,raw5=release5.load5(c4,c5,old4,raw4,a.gate05_release)
    m,ns=accepted5(a.evidence_dir,lab,p2,p3,c4,c5,c6,old4,old5)
    return token,old5,raw5,m,ns
