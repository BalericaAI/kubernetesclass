"""Project 10 Gate 01 configuration and manifest factories."""
from pathlib import Path
from typing import Literal
import hashlib
import ipaddress
import json
import re

from pydantic import BaseModel, ConfigDict, Field, model_validator

NAMES = {
    "p10-mcp-gateway": "mcp-gateway-sa", "p10-mcp": "mcp-server-sa",
    "p10-pki": "pki-sa", "p10-identity": "identity-sa",
    "p10-policy-system": "opa-sa", "p10-falcon": "falcon-sa",
    "p10-lindworm": "lindworm-sa", "p10-observability": "vertex-probe-sa",
    "p10-security-testing": "network-probe-sa",
}
NET = "p10-security-testing"
OBS = "p10-observability"
TARGET = "p10-gate01-target"
LABEL = "p10-gate01-role"
OWNER = {"project": "project10", "managed-by": "gate01-probe"}

class DNS(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    mode: Literal["pod-selector", "node-local-ip"]
    namespace: str | None = None
    labels: dict[str, str] | None = None
    cidr: str | None = None

    @model_validator(mode="after")
    def validate_mode(self):
        if self.mode == "pod-selector":
            if self.namespace != "kube-system" or not self.labels or self.cidr:
                raise ValueError("Use explicit kube-system DNS labels")
        else:
            if self.namespace or self.labels or not self.cidr:
                raise ValueError("Provide only the verified node-local DNS CIDR")
            ip = ipaddress.ip_network(self.cidr)
            if ip.version != 4 or ip.prefixlen != 32 or not ip.is_link_local:
                raise ValueError("Node-local DNS must be a verified link-local IPv4 /32")
        return self

class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    cloud: Literal["gcp"]
    provider: Literal["vertex"]
    model_family: Literal["gemini"]
    project: str = Field(pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    cluster_location: str = Field(pattern=r"^[a-z][a-z0-9-]+$")
    cluster: str = Field(pattern=r"^[a-z][a-z0-9-]+$")
    vertex_location: str = Field(pattern=r"^[a-z][a-z0-9-]+$")
    model_id: str = Field(pattern=r"^gemini-[A-Za-z0-9_.-]+$")
    artifact_location: str = Field(pattern=r"^[a-z][a-z0-9-]+$")
    artifact_repository: str = Field(pattern=r"^[a-z][a-z0-9_-]+$")
    probe_image: str
    dns: DNS
    google_api_cidr: Literal["199.36.153.8/30", "199.36.153.4/30"]
    fallback_enabled: Literal[False]

    @model_validator(mode="after")
    def verify_registry(self):
        prefix = f"{self.artifact_location}-docker.pkg.dev/{self.project}/{self.artifact_repository}/"
        if not self.probe_image.startswith(prefix) or not re.fullmatch(
                r"[a-z0-9][a-z0-9_./-]*@sha256:[a-f0-9]{64}", self.probe_image[len(prefix):]):
            raise ValueError("Use a repository-local probe image pinned by SHA256 digest")
        return self

    @property
    def context(self):
        return f"gke_{self.project}_{self.cluster_location}_{self.cluster}"

def read_config(path):
    data = Path(path).read_bytes()
    return Settings.model_validate_json(data), hashlib.sha256(data).hexdigest()

def detect_cloud(nodes):
    ids = [n.get("spec", {}).get("providerID", "") for n in nodes]
    if not ids:
        return "unknown"
    providers = {"gcp" if p.startswith("gce://") else
                 "aws" if p.startswith("aws://") else "unknown" for p in ids}
    return next(iter(providers)) if len(providers) == 1 else "mixed"

def meta(name, ns, labels=None):
    return {"name": name, "namespace": ns, "labels": {**OWNER, **(labels or {})}}

def selector(*roles):
    return {"matchExpressions": [{"key": LABEL, "operator": "In", "values": list(roles)}]}

def policy(name, ns, select, direction, rules):
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": meta(name, ns),
            "spec": {"podSelector": select, "policyTypes": [direction.capitalize()], direction: rules}}

def dns_rule(cfg):
    if cfg.dns.mode == "pod-selector":
        peer = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": cfg.dns.namespace}},
                "podSelector": {"matchLabels": cfg.dns.labels}}
    else:
        peer = {"ipBlock": {"cidr": cfg.dns.cidr}}
    return {"to": [peer], "ports": [{"protocol": p, "port": 53} for p in ("UDP", "TCP")]}

def ports(*numbers):
    return [{"protocol": "TCP", "port": n} for n in numbers]

def container(cfg, mode, env=None):
    return {"name": "probe", "image": cfg.probe_image, "imagePullPolicy": "IfNotPresent",
            "args": [mode], "env": [{"name": k, "value": v} for k, v in (env or {}).items()],
            "resources": {"requests": {"cpu": "50m", "memory": "128Mi"},
                          "limits": {"cpu": "500m", "memory": "256Mi"}},
            "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001,
                                "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]}},
            "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}]}

def pod_spec(cfg, mode, sa, standard, env=None, restart="Never"):
    result = {"serviceAccountName": sa, "automountServiceAccountToken": False,
              "restartPolicy": restart, "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
              "containers": [container(cfg, mode, env)], "volumes": [{"name": "tmp", "emptyDir": {"sizeLimit": "32Mi"}}]}
    if standard:
        result["nodeSelector"] = {"iam.gke.io/gke-metadata-server-enabled": "true"}
    return result

def job(cfg, name, ns, role, mode, standard):
    env = ({"GCP_PROJECT": cfg.project, "VERTEX_LOCATION": cfg.vertex_location,
            "VERTEX_MODEL_ID": cfg.model_id} if mode == "vertex" else
           {"TARGET_HOST": f"{TARGET}.{NET}.svc.cluster.local", "TARGET_PORT": "8080"})
    return {"apiVersion": "batch/v1", "kind": "Job", "metadata": meta(name, ns),
            "spec": {"backoffLimit": 0, "activeDeadlineSeconds": 120,
                     "template": {"metadata": {"labels": {**OWNER, LABEL: role}},
                                  "spec": pod_spec(cfg, mode, NAMES[ns], standard, env)}}}

def manifest_groups(cfg, dataplane_v2, autopilot):
    standard = not autopilot
    server = pod_spec(cfg, "server", NAMES[NET], standard, restart="Always")
    server["containers"][0]["ports"] = [{"containerPort": 8080}]
    server["containers"][0]["readinessProbe"] = {"tcpSocket": {"port": 8080}, "periodSeconds": 2}
    target = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta(TARGET, NET),
              "spec": {"replicas": 1, "selector": {"matchLabels": {LABEL: "target"}},
                       "template": {"metadata": {"labels": {**OWNER, LABEL: "target"}}, "spec": server}}}
    service = {"apiVersion": "v1", "kind": "Service", "metadata": meta(TARGET, NET),
               "spec": {"type": "ClusterIP", "selector": {LABEL: "target"},
                        "ports": [{"port": 8080, "targetPort": 8080}]}}
    net_dns = policy("p10-gate01-net-dns", NET, selector("net-allow","net-egress-deny","net-ingress-deny"),
                     "egress", [dns_rule(cfg)])
    net_allow = policy("p10-gate01-net-egress", NET, selector("net-allow","net-ingress-deny"),
                       "egress", [{"to": [{"podSelector": selector("target")}], "ports": ports(8080)}])
    net_ingress = policy("p10-gate01-net-ingress", NET, selector("target"), "ingress",
                         [{"from": [{"podSelector": selector("net-allow","net-egress-deny")}],
                           "ports": ports(8080)}])
    # Documented GKE metadata egress for current standard vs Dataplane V2.
    metadata_cidr, metadata_ports = ("169.254.169.254/32", (80,8080)) if dataplane_v2 else ("169.254.169.252/32", (987,988))
    vertex_allow = policy("p10-gate01-vertex-egress", OBS, selector("vertex"), "egress",
                          [dns_rule(cfg), {"to": [{"ipBlock": {"cidr": metadata_cidr}}], "ports": ports(*metadata_ports)},
                           {"to": [{"ipBlock": {"cidr": cfg.google_api_cidr}}], "ports": ports(443)}])
    return {
        "00-setup.json": [net_dns, net_allow, net_ingress, vertex_allow, target, service],
        "01-positive.json": [job(cfg, "p10-gate01-positive", NET, "net-allow", "net-allow", standard)],
        "02-negative.json": [job(cfg, "p10-gate01-egress-deny", NET, "net-egress-deny", "net-egress-deny", standard),
                              job(cfg, "p10-gate01-ingress-deny", NET, "net-ingress-deny", "net-ingress-deny", standard)],
        "03-final-positive.json": [job(cfg, "p10-gate01-positive-after", NET, "net-allow", "net-allow", standard)],
        "04-vertex.json": [job(cfg, "p10-gate01-vertex", OBS, "vertex", "vertex", standard)]
    }

def render(groups, directory):
    directory=Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    for filename, items in groups.items():
        (directory/filename).write_text(json.dumps({"apiVersion":"v1","kind":"List","items":items}, indent=2)+"\n")
