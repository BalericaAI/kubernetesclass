"""Gate 04 config and prior-evidence bindings, using earlier canonical code."""
from __future__ import annotations
import json
import re
import ssl
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate03-kong-authentication"))
from gate03_common import read_configs as read_previous, G3_FILES
sys.path.pop(0)
sys.path.insert(0,str(ROOT/"gates/gate02-backends"))
from common import g1, probe, sha, config_hash, verify_run, gate01_metadata, DIGEST_RE, RUN_RE
import validate as g2
sys.path.pop(0)

NS="policy-system"
DEPLOY="opa-runtime"
SERVICE="opa-runtime-service"
SA="opa-runtime-sa"
TLS_SECRET="opa-runtime-tls"
PROBE="gate04-opa-service-probe"
PROBE_NS="security-testing"
PROBE_TOKEN="gate04-opa-probe-token"
REPLICAS=2
PORT=8181
FIELDS={"gate03_run_id","gate03_acceptance_ref","opa_image","opa_version","opa_review_ref",
        "ca_file","ca_sha256","local_https_port","maximum_probe_age_minutes"}
PREV_REQUIRED={f"G03-{n:02}" for n in range(1,18)}
G4_FILES={"run-metadata.json","gate-results.json","gate-report.md","junit.xml","sanitized-events.jsonl"}
SOURCE_RULES=("authz.rego","api_authz.rego")
TEST_FILES=("gate04_bootstrap_test.rego","gate04_api_test.rego")
PROBE_SOURCE=ROOT/"tests/integration/gate04_opa_probe.py"

def read_configs(lp,p2,p3,p4):
    lab,prev2,prev3=read_previous(lp,p2,p3)
    cfg=json.loads(p4.read_text(encoding="utf-8"))
    if not isinstance(cfg,dict) or set(cfg)!=FIELDS: raise g1.ConfigError("Unexpected Gate 04 config shape")
    for k in FIELDS-{"local_https_port","maximum_probe_age_minutes"}: g1.required_str(cfg,k)
    if not RUN_RE.fullmatch(cfg["gate03_run_id"]) or not cfg["gate03_run_id"].startswith(f"gate03-{lab['lab_id']}-"):
        raise g1.ConfigError("Expected approved Gate 03 final run ID")
    if not DIGEST_RE.fullmatch(cfg["opa_image"]): raise g1.ConfigError("OPA image must be digest-pinned")
    if not re.fullmatch(r"1\.\d+\.\d+",cfg["opa_version"]): raise g1.ConfigError("Approve exact stable OPA v1 version")
    if not re.fullmatch(r"[0-9a-f]{64}",cfg["ca_sha256"]): raise g1.ConfigError("Expected approved CA hash")
    if type(cfg["local_https_port"]) is not int or not 1024<=cfg["local_https_port"]<=65535: raise g1.ConfigError("Invalid local HTTPS port")
    if type(cfg["maximum_probe_age_minutes"]) is not int or not 5<=cfg["maximum_probe_age_minutes"]<=180: raise g1.ConfigError("Invalid probe age")
    return lab,prev2,prev3,cfg

def prior(evidence,lab,p2,p3,cfg):
    m=verify_run(evidence,cfg["gate03_run_id"],G3_FILES,PREV_REQUIRED)
    if (m.get("gate")!="03" or m.get("phase")!="final" or m.get("lab_id")!=lab["lab_id"]
        or m.get("lab_config_sha256")!=config_hash(lab) or m.get("gate03_config_sha256")!=config_hash(p3)
        or m.get("gate02_run_id")!=p3["gate02_run_id"]):
        raise g1.CheckError("Accepted Gate 03 evidence doesn't match approved lab")
    g01=gate01_metadata(evidence,lab,p2)
    uids=g01["namespace_uids"]
    if any(not probe.canonical_uuid(uids.get(n)) for n in (NS,PROBE_NS)):
        raise g1.CheckError("Original policy/test namespace UIDs missing")
    return uids

def service_host(lab):
    return f"{SERVICE}.{NS}.svc."+lab["dns_target"].rstrip(".").removeprefix("kubernetes.default.svc.")

def ca_path(cfg):
    p=ROOT/cfg["ca_file"]
    if not p.is_file() or p.stat().st_size>65536 or sha(p.read_bytes())!=cfg["ca_sha256"]: raise g1.CheckError("Approved CA bytes missing, excessive size or hash mismatch")
    ssl.create_default_context(cafile=str(p))  # actual parse, no verification disable
    return p

def labels(lab,component="opa-runtime"):
    return {"app.kubernetes.io/part-of":"project9-opa-runtime","app.kubernetes.io/name":component,
            "daneel.lab/id":lab["lab_id"],"app.kubernetes.io/component":"policy-decision" if component==DEPLOY else "gate04-probe"}

def meta(lab,name,ns=NS,component=DEPLOY):
    return {"name":name,"namespace":ns,"labels":labels(lab,component)}

def cli_args(p):
    p.add_argument("--lab-config",type=Path,default=ROOT/"requirements/lab-config.local.yaml")
    p.add_argument("--gate02-config",type=Path,default=ROOT/"build/gate02-config.local.yaml")
    p.add_argument("--gate03-config",type=Path,default=ROOT/"build/gate03-config.local.yaml")
    p.add_argument("--config",type=Path,default=ROOT/"build/gate04-config.local.yaml")
    p.add_argument("--evidence-dir",type=Path,default=ROOT/"evidence")
    p.add_argument("--token",type=Path,default=ROOT/"build/gate04/decision-client.token")

def read_cli(a):
    return read_configs(a.lab_config,a.gate02_config,a.gate03_config,a.config)
