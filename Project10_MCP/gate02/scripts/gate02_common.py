"""Render narrow policy exceptions over Gate 01; no cloud mutation."""
import hashlib
import json
from pathlib import Path
import re
import sys
from pydantic import BaseModel, ConfigDict, Field

NAMES = {
    "p10-mcp":"mcp-server-sa", "p10-falcon":"falcon-sa", "p10-lindworm":"lindworm-sa",
    "p10-security-testing":"network-probe-sa",
}
NET="p10-security-testing"
MCP="p10-mcp"
LABELS={"project":"project10","managed-by":"gate02"}
ROLE="p10-gate02-role"
RUN="p10-gate02-run"

class Settings(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    image: str
    run_id: str=Field(pattern=r"^[a-f0-9]{10}$")

def load_settings(path,g1):
    raw=Path(path).read_bytes()
    cfg=Settings.model_validate_json(raw)
    prefix=f"{g1.artifact_location}-docker.pkg.dev/{g1.project}/{g1.artifact_repository}/"
    if not cfg.image.startswith(prefix) or not re.fullmatch(r"[a-z0-9][a-z0-9_./-]*@sha256:[a-f0-9]{64}",
                                                            cfg.image[len(prefix):]):
        raise ValueError("Gate 02 image must be digest-pinned in approved Gate 01 registry")
    return cfg,hashlib.sha256(raw).hexdigest()

def gate01_guard(directory, config, report, checks):
    """Reuse the actual previous Gate's read-only guard, not its obsolete policy inventory."""
    d=Path(directory).resolve()
    sys.path.insert(0,str(d/"scripts"))
    from gate01_common import read_config
    from validate_gate01 import preflight
    g1,digest=read_config(config)
    evidence=Path(report)
    content=evidence.read_bytes()
    h=hashlib.sha256(content).hexdigest()
    if evidence.with_suffix(evidence.suffix+".sha256").read_text().split()[0]!=h:
        raise ValueError("Gate 01 evidence hash mismatch")
    prev=json.loads(content)
    if (prev.get("project"),prev.get("gate"),prev.get("phase"),prev.get("status"),prev.get("config_sha256")) != (
        "Project10","01","live","PASS",digest) or not prev.get("checks") or any(c.get("status")!="PASS" for c in prev["checks"]):
        raise ValueError("Gate 01 live PASS tied to the configured environment is required")
    checks.append({"check":"gate01-evidence","status":"PASS","detail":"Previous live report and hash match; review authenticity separately"})
    facts={}
    preflight(g1,checks,facts)
    return g1,digest,h,facts

def labels(role, run=None):
    result={**LABELS, ROLE:role}
    if run:result[RUN]=run
    return result

def metadata(name, ns, extra=None):
    return {"name":name,"namespace":ns,"labels":{**LABELS,**(extra or {})}}

def peer(namespace, role, run=None):
    return {"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":namespace}},
            "podSelector":{"matchLabels":labels(role,run)}}

def port():
    return [{"protocol":"TCP","port":8080}]

def network_policy(name,ns,role,direction,rules,run=None):
    return {"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":metadata(name,ns),
            "spec":{"podSelector":{"matchLabels":labels(role,run)},"policyTypes":[direction.capitalize()],direction:rules}}

def dns_rule(g1):
    if g1.dns.mode=="pod-selector":
        p={"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":g1.dns.namespace}},
           "podSelector":{"matchLabels":g1.dns.labels}}
    else:p={"ipBlock":{"cidr":g1.dns.cidr}}
    return {"to":[p],"ports":[{"protocol":"UDP","port":53},{"protocol":"TCP","port":53}]}

def pod(cfg,ns,mode,restart="Always"):
    container={"name":"application","image":cfg.image,"imagePullPolicy":"IfNotPresent","args":[mode],
               "resources":{"requests":{"cpu":"100m","memory":"128Mi"},"limits":{"cpu":"500m","memory":"256Mi"}},
               "securityContext":{"runAsNonRoot":True,"runAsUser":10001,"runAsGroup":10001,
                   "allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True,"capabilities":{"drop":["ALL"]}},
               "volumeMounts":[{"name":"tmp","mountPath":"/tmp"}]}
    if restart=="Always":
        container.update({"ports":[{"containerPort":8080}],
                          "readinessProbe":{"httpGet":{"path":"/healthz","port":8080},"periodSeconds":3},
                          "livenessProbe":{"httpGet":{"path":"/healthz","port":8080},"periodSeconds":15}})
    return {"serviceAccountName":NAMES[ns],"automountServiceAccountToken":False,
            "restartPolicy":restart,"enableServiceLinks":False,
            "securityContext":{"seccompProfile":{"type":"RuntimeDefault"}},
            "containers":[container],"volumes":[{"name":"tmp","emptyDir":{"sizeLimit":"32Mi"}}]}

def application(cfg,role,ns,name):
    lab=labels(role)
    return [
      {"apiVersion":"apps/v1","kind":"Deployment","metadata":metadata(name,ns),
       "spec":{"replicas":1,"strategy":{"type":"Recreate"},"selector":{"matchLabels":lab},
               "template":{"metadata":{"labels":lab},"spec":pod(cfg,ns,role)}}},
      {"apiVersion":"v1","kind":"Service","metadata":metadata(name,ns),
       "spec":{"type":"ClusterIP","selector":lab,"ports":[{"name":"http","port":8080,"targetPort":8080}]}}]

def job(cfg,mode,role):
    name=f"p10-gate02-{mode}-{cfg.run_id}"
    return {"apiVersion":"batch/v1","kind":"Job","metadata":metadata(name,NET,{RUN:cfg.run_id}),
            "spec":{"backoffLimit":0,"activeDeadlineSeconds":180,
                    "template":{"metadata":{"labels":labels(role,cfg.run_id)},"spec":pod(cfg,NET,mode,"Never")}}}

def groups(cfg,g1):
    policies=[
      network_policy("gate02-mcp-ingress",MCP,"mcp","ingress",
                     [{"from":[peer(NET,"client",cfg.run_id)],"ports":port()}]),
      network_policy("gate02-mcp-egress",MCP,"mcp","egress",
                     [dns_rule(g1),{"to":[peer("p10-falcon","falcon"),peer("p10-lindworm","lindworm")],"ports":port()}]),
      network_policy("gate02-falcon-ingress","p10-falcon","falcon","ingress",
                     [{"from":[peer(MCP,"mcp")],"ports":port()}]),
      network_policy("gate02-lindworm-ingress","p10-lindworm","lindworm","ingress",
                     [{"from":[peer(MCP,"mcp")],"ports":port()}]),
      network_policy("gate02-client-egress",NET,"client","egress",
                     [dns_rule(g1),{"to":[peer(MCP,"mcp")],"ports":port()}],cfg.run_id),
      network_policy("gate02-denied-egress",NET,"denied","egress",
                     [dns_rule(g1),{"to":[peer(MCP,"mcp")],"ports":port()}],cfg.run_id),
    ]
    return {"00-policies.json":policies,
            "01-backends.json":application(cfg,"falcon","p10-falcon","falcon")+application(cfg,"lindworm","p10-lindworm","lindworm"),
            "02-mcp.json":application(cfg,"mcp",MCP,"mcp-server"),
            "03-client.json":[job(cfg,"exercise","client")],
            "04-denied.json":[job(cfg,"denied","denied")],
            "05-after.json":[job(cfg,"after","client")]}

def render(manifests,directory):
    d=Path(directory);d.mkdir(parents=True,exist_ok=True)
    for name,items in manifests.items():
        (d/name).write_text(json.dumps({"apiVersion":"v1","kind":"List","items":items},indent=2)+"\n")
