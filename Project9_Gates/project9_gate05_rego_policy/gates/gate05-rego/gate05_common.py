"""Gate 05 config, accepted evidence and imports of earlier canonical helpers."""
from __future__ import annotations
import importlib.util
import json
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate04-opa-runtime"))
from gate04_common import *
from opa_credentials import read_token
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    m=importlib.util.module_from_spec(spec); sys.modules[name]=m; spec.loader.exec_module(m)
    return m
g4=module("gate04_validator",ROOT/"gates/gate04-opa-runtime/validate.py")
sys.path.pop(0)
sys.path.insert(0,str(ROOT/"policies/release"))
import release_policy as previous_release
sys.path.pop(0)
PROBE5="gate05-opa-service-probe"
TOKEN5="gate05-opa-probe-token"
SOURCE5=ROOT/"policies/rego/gate05/authz.rego"
TEST5=ROOT/"tests/policy/gate05_authz_test.rego"
MATRIX5=ROOT/"tests/policy/gate05_matrix.json"
PROBE5_SOURCE=ROOT/"tests/integration/gate05_policy_probe.py"
STAGE5="gate05-static-grants"
FILES5=G4_FILES
def config5(path,lab):
    cfg=json.loads(path.read_text())
    if not isinstance(cfg,dict) or set(cfg)!={"gate04_run_id","gate04_acceptance_ref","policy_review_ref"}:
        raise g1.ConfigError("Unexpected Gate 05 config shape")
    for key in cfg: g1.required_str(cfg,key)
    if not RUN_RE.fullmatch(cfg["gate04_run_id"]) or not cfg["gate04_run_id"].startswith(f"gate04-{lab['lab_id']}-"):
        raise g1.ConfigError("Expected accepted Gate 04 final run")
    return cfg
def accepted4(evidence,lab,p2,p3,c4,c5,old):
    namespaces=prior(evidence,lab,p2,p3,c4)
    m=verify_run(evidence,c5["gate04_run_id"],G4_FILES,g4.VERIFY_IDS|{"G04-18"})
    expected={"gate":"04","phase":"final","lab_id":lab["lab_id"],"gate03_run_id":c4["gate03_run_id"],
              "lab_config_sha256":config_hash(lab),"gate04_config_sha256":config_hash(c4),
              "opa_version":c4["opa_version"],"opa_image":c4["opa_image"],"policy_revision":old["revision"]}
    if any(m.get(k)!=v for k,v in expected.items()) or any(m.get("namespace_uids",{}).get(k)!=namespaces[k] for k in (NS,PROBE_NS)):
        raise g1.CheckError("Accepted Gate 04 proof differs from approved configuration or revision")
    ids=m.get("object_uids",{})
    if any(not probe.canonical_uuid(ids.get(k)) for k in ("deployment","service","serviceaccount","configmap")):
        raise g1.CheckError("Accepted object UIDs missing")
    replicas=m.get("replica_uids",{})
    if len(replicas)!=REPLICAS or len(set(replicas.values()))!=REPLICAS or any(not probe.canonical_uuid(x) for x in replicas.values()) or set(m.get("ready_endpoint_uids",[]))!=set(replicas.values()):
        raise g1.CheckError("Accepted replica evidence invalid")
    return m,namespaces
def args5(p):
    cli_args(p)
    p.add_argument("--gate05-config",type=Path,default=ROOT/"build/gate05-config.local.yaml")
    p.add_argument("--previous-release",type=Path,default=ROOT/"build/gate04/release")
    p.add_argument("--release",type=Path,default=ROOT/"build/gate05/release")
    p.add_argument("--opa-cli",default="opa")
def configs5(a):
    lab,p2,p3,c4=read_cli(a)
    return lab,p2,p3,c4,config5(a.gate05_config,lab)
