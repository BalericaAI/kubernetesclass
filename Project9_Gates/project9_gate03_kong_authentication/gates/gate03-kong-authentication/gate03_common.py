"""Gate 03 contracts, prerequisite checking and shared object definitions."""
from __future__ import annotations
import importlib.util
import json
import re
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
# Reuse the earlier gate's verified contract. No Python dependency beyond stdlib.
sys.path.insert(0,str(ROOT/"gates/gate02-backends"))
from common import g1, G2_FILES, verify_run, config_hash, load_configs, probe, sha, RUN_RE
import validate as g2
sys.path.pop(0)
CONSUMERS=("chewbacca","darth-malgus","hk-47")
TARGETS={"falcon":("falcon-service",12000,"/falcon"),
         "lindworm":("lindworm-service",3653,"/lindworm"),
         "security-testing":("gate03-identity",8080,"/gate03/identity")}
PLUGIN="gate03-key-auth"
OBSERVER="gate03-identity"
TLS_SECRET="gate03-edge-tls"
IDENTITY_SCRIPT=ROOT/"tests/integration/gate03_identity_observer.py"
CONFIG_FIELDS={"gate02_run_id","gate02_acceptance_ref","kong_review_ref","ingress_class","hostname","ca_file","ca_sha256","local_https_port"}
KEY_CONFIG={"key_names":["apikey"],"key_in_header":True,"key_in_query":False,
            "key_in_body":False,"hide_credentials":True}
READY_IDS={f"G02-{n:02}" for n in range(1,9)} | {"G02-09.1","G02-09.2","G02-09.3","G02-11.1","G02-11.2","G02-12","G02-13","G02-14"}
G3_FILES={"run-metadata.json","gate-results.json","gate-report.md","junit.xml","sanitized-events.jsonl"}
def read_configs(lab_path,g2_path,g3_path):
    lab,previous=load_configs(lab_path,g2_path)
    cfg=json.loads(g3_path.read_text(encoding="utf-8"))
    if not isinstance(cfg,dict) or set(cfg)!=CONFIG_FIELDS:
        raise g1.ConfigError("Unexpected Gate 03 configuration shape")
    for k in CONFIG_FIELDS-{"local_https_port"}:
        g1.required_str(cfg,k)
    if not RUN_RE.fullmatch(cfg["gate02_run_id"]) or not cfg["gate02_run_id"].startswith(f"gate02-{lab['lab_id']}-"):
        raise g1.ConfigError("Expected accepted Gate 02 final run ID")
    g1.check_name(cfg["ingress_class"],"ingress_class")
    host=cfg["hostname"]
    if len(host)>253 or "." not in host or any(not g1.NAME_PATTERN.fullmatch(x) or len(x)>63 for x in host.split(".")):
        raise g1.ConfigError("Use an approved exact private DNS hostname, no wildcard")
    if not re.fullmatch(r"[0-9a-f]{64}",cfg["ca_sha256"]):
        raise g1.ConfigError("Use approved CA file SHA-256")
    if type(cfg["local_https_port"]) is not int or not 1024<=cfg["local_https_port"]<=65535:
        raise g1.ConfigError("Use local unprivileged port")
    if lab["kong"]["proxy_service_type"]!="ClusterIP":
        raise g1.ConfigError("Gate 03 requires an instructor-approved ClusterIP Kong proxy; do not expose or alter Project 8")
    return lab,previous,cfg

def prerequisite(root,lab,previous,cfg):
    meta=verify_run(root,cfg["gate02_run_id"],G2_FILES,READY_IDS)
    if (meta.get("gate")!="02" or meta.get("phase")!="final" or meta.get("lab_id")!=lab["lab_id"]
        or meta.get("lab_config_sha256")!=config_hash(lab) or meta.get("gate02_config_sha256")!=config_hash(previous)
        or meta.get("gate01_run_id")!=previous["gate01_run_id"] or meta.get("image")!=previous["kingdoms_image"]
        or any(not probe.canonical_uuid(meta.get("namespace_uids",{}).get(n)) for n in TARGETS)
        or any(not probe.canonical_uuid(meta.get("deployment_uids",{}).get(n)) for n in probe.PORTS)):
        raise g1.CheckError("Gate 02 final evidence does not match this approved configuration")
    return meta

def metadata(name,namespace,lab,annotations=None):
    result={"name":name,"namespace":namespace,"labels":{"app.kubernetes.io/part-of":"project9-opa-runtime",
              "daneel.lab/id":lab["lab_id"],"app.kubernetes.io/component":"gate03-authentication"}}
    if annotations: result["annotations"]=annotations
    return result

def credential_name(username,rotated=False):
    return "gate03-"+username+"-key-"+("v2" if rotated and username=="chewbacca" else "v1")

def consumer_objects(lab,cfg,rotated=False):
    return [{"apiVersion":"configuration.konghq.com/v1","kind":"KongConsumer",
             "metadata":metadata("gate03-"+u,"security-testing",lab,{"kubernetes.io/ingress.class":cfg["ingress_class"]}),
             "username":u,"credentials":[credential_name(u,rotated)]} for u in CONSUMERS]

def route_objects(lab,cfg):
    result=[]
    for ns,(service,port,path) in TARGETS.items():
        result.extend([
            {"apiVersion":"configuration.konghq.com/v1","kind":"KongPlugin",
             "metadata":metadata(PLUGIN,ns,lab),"plugin":"key-auth","config":dict(KEY_CONFIG)},
            {"apiVersion":"networking.k8s.io/v1","kind":"Ingress",
             "metadata":metadata("gate03-"+ns,ns,lab,{"konghq.com/plugins":PLUGIN,
                   "konghq.com/protocols":"https","konghq.com/strip-path":"true",
                   "konghq.com/https-redirect-status-code":"426"}),
             "spec":{"ingressClassName":cfg["ingress_class"],"rules":[{"host":cfg["hostname"],"http":{"paths":[
                 {"path":path,"pathType":"Exact" if ns=="security-testing" else "Prefix",
                  "backend":{"service":{"name":service,"port":{"number":port}}}}]}}]}}])
        # One TLS certificate/SNI for the exact shared private host; keep
        # the TLS reference with Falcon when the temporary observer is removed.
        if ns=="falcon":
            result[-1]["spec"]["tls"]=[{"hosts":[cfg["hostname"]],"secretName":TLS_SECRET}]
    return result

def observer_objects(lab,previous):
    labels={"app.kubernetes.io/part-of":"project9-opa-runtime","daneel.lab/id":lab["lab_id"],
            "app.kubernetes.io/name":OBSERVER,"app.kubernetes.io/component":"gate03-authentication"}
    m=metadata(OBSERVER,"security-testing",lab); m["labels"]=labels
    sec={"runAsNonRoot":True,"runAsUser":65532,"runAsGroup":65532,"seccompProfile":{"type":"RuntimeDefault"}}
    cs={"allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True,"capabilities":{"drop":["ALL"]}}
    return [
        {"apiVersion":"v1","kind":"ServiceAccount","metadata":m,"automountServiceAccountToken":False},
        {"apiVersion":"v1","kind":"Service","metadata":m,"spec":{"type":"ClusterIP","selector":labels,
            "ports":[{"name":"http","port":8080,"targetPort":8080,"protocol":"TCP"}]}},
        {"apiVersion":"v1","kind":"Pod","metadata":m,"spec":{"serviceAccountName":OBSERVER,"automountServiceAccountToken":False,
            "restartPolicy":"Never","securityContext":sec,"containers":[{"name":"observer","image":previous["kingdoms_image"],
            "command":["python","-c",IDENTITY_SCRIPT.read_text(encoding="utf-8")],"ports":[{"name":"http","containerPort":8080}],
            "securityContext":cs,"resources":{"requests":{"cpu":"50m","memory":"64Mi"},"limits":{"cpu":"200m","memory":"128Mi"}},
            "readinessProbe":{"httpGet":{"path":"/healthz","port":8080},"periodSeconds":3},
            "livenessProbe":{"httpGet":{"path":"/healthz","port":8080},"periodSeconds":10}}]}}]

def all_objects(lab,previous,cfg,rotated=False):
    return observer_objects(lab,previous)+consumer_objects(lab,cfg,rotated)+route_objects(lab,cfg)

def object_id(obj):
    m=obj["metadata"]; return obj["kind"].lower(),m["namespace"],m["name"]

def object_file(obj):
    kind,ns,name=object_id(obj)
    return f"{ns}-{kind}-{name}.yaml"

def ca_path(cfg):
    p=ROOT/cfg["ca_file"]
    if not p.is_file() or sha(p.read_bytes())!=cfg["ca_sha256"]:
        raise g1.CheckError("Approved CA certificate file missing or hash mismatch")
    return p

def cli_args(p):
    p.add_argument("--lab-config",type=Path,default=ROOT/"requirements/lab-config.local.yaml")
    p.add_argument("--gate02-config",type=Path,default=ROOT/"build/gate02-config.local.yaml")
    p.add_argument("--config",type=Path,default=ROOT/"build/gate03-config.local.yaml")
    p.add_argument("--evidence-dir",type=Path,default=ROOT/"evidence")
