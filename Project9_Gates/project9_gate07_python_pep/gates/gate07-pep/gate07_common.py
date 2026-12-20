"""Gate 07 approved config, source binding and accepted Gate 06 evidence."""
from __future__ import annotations
import sys
from pathlib import Path
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate06-iam-data"))
from gate06_common import *
g6=module("gate06_validator_gate07",ROOT/"gates/gate06-iam-data/validate.py")
sys.path.pop(0)
sys.path.insert(0,str(ROOT/"policies/release"))
from release_gate06 import load6
sys.path.pop(0)
PEP_NS="ops"
PEP_DEPLOY="policy-enforcement-point"
PEP_SVC="pep-service"
PEP_SA="pep-sa"
PROBE7="gate07-pep-probe"
PROBE7_SOURCE=ROOT/"tests/integration/gate07_locked_probe.py"
FILES7=G4_FILES
APP=ROOT/"apps/pep"
ROUTES=ROOT/"requirements/routes.json"

def source_digest():
    files=sorted([*list((APP/"pep").glob("*.py")),APP/"requirements.txt",APP/"Dockerfile",APP/"Dockerfile.dockerignore",ROUTES])
    return config_hash({str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in files})

def config7(path,lab):
    c=json.loads(path.read_text())
    fields={"gate06_run_id","gate06_acceptance_ref","pep_image","pep_source_sha256","pep_review_ref"}
    if not isinstance(c,dict) or set(c)!=fields: raise g1.ConfigError("Unexpected Gate 07 configuration")
    for k in c: g1.required_str(c,k)
    if not RUN_RE.fullmatch(c["gate06_run_id"]) or not c["gate06_run_id"].startswith(f"gate06-{lab['lab_id']}-"):
        raise g1.ConfigError("Expected accepted Gate 06 final run")
    if not DIGEST_RE.fullmatch(c["pep_image"]) or c["pep_source_sha256"]!=source_digest():
        raise g1.ConfigError("Approved PEP source digest or image pin mismatch")
    return c
def args7(p):
    args6(p)
    p.add_argument("--gate07-config",type=Path,default=ROOT/"build/gate07-config.local.yaml")
def configs7(a):
    lab,p2,p3,c4,c5,c6=configs6(a)
    return lab,p2,p3,c4,c5,c6,config7(a.gate07_config,lab)
def accepted6(a,lab,p2,p3,c4,c5,c6,c7):
    # Reuse the prior credential only locally to verify previous release chain.
    _,old,raw5,m5,ns=chain(a,lab,p2,p3,c4,c5,c6)
    releases=load6(c4,c5,c6,old,raw5,a.release_dir)
    rel,raw=releases["restored"]
    meta=verify_run(a.evidence_dir,c7["gate06_run_id"],FILES6,g6.required("final"))
    expected={"gate":"06","phase":"final","lab_id":lab["lab_id"],"gate05_run_id":c6["gate05_run_id"],
              "lab_config_sha256":config_hash(lab),"gate04_config_sha256":config_hash(c4),"gate05_config_sha256":config_hash(c5),
              "gate06_config_sha256":config_hash(c6),"opa_image":c4["opa_image"],"opa_version":c4["opa_version"],
              "policy_revision":rel["revision"],"previous_revision":rel["previous_revision"],"iam_version":3,"iam_sha256":rel["iam_sha256"],"api_cases":148}
    if any(meta.get(k)!=v for k,v in expected.items()) or any(meta.get("namespace_uids",{}).get(k)!=ns[k] for k in (NS,PROBE_NS)):
        raise g1.CheckError("Gate 06 final evidence differs from approved restored revision/config")
    snapshot_checks(meta)
    if not probe.canonical_uuid(meta.get("probe_pod_uid")) or not probe.canonical_uuid(meta.get("probe_run_id")):
        raise g1.CheckError("Missing Gate 06 final probe identity")
    if any(meta["object_uids"][k]!=m5["object_uids"][k] for k in ("deployment","service","serviceaccount")):
        raise g1.CheckError("Gate 06 persistent OPA identity differs")
    history=g6.Gate06(SimpleNamespace(phase="final",evidence_dir=a.evidence_dir,token=a.token,release_dir=a.release_dir,
                        opa_cli=a.opa_cli,previous_run=meta.get("previous_run_id"),manifests=ROOT/"build/gate06/manifests"),lab,p2,p3,c4,c5,c6)
    history.accepted=ns; history.accepted5=m5; history.old=old; history.releases=releases
    revoked=history.stage_evidence(meta.get("previous_run_id"),"revoked")
    if meta["object_uids"]["configmap"] in {h["object_uids"]["configmap"] for _,h in history.history} or set(meta["replica_uids"].values())&set(revoked["replica_uids"].values()):
        raise g1.CheckError("Final restoration did not establish a new release/replicas")
    original=gate01_metadata(a.evidence_dir,lab,p2)["namespace_uids"]
    if not probe.canonical_uuid(original.get(PEP_NS)):
        raise g1.CheckError("Original ops namespace UID missing")
    return rel,raw,meta,{**ns,PEP_NS:original[PEP_NS]}
