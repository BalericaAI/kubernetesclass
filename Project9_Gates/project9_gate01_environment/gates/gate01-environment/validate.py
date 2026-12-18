#!/usr/bin/env python3
"""Gate 01 — read-only GKE readiness checks. Python 3.10+, standard library.

No workload creation, deletion, exec, secret read or live fault injection. The
auth can-i queries use non-persistent SelfSubjectAccessReview API requests.
All remote kube requests are pinned to the configured context. Reports never
include raw kubectl/gcloud responses or command stderr.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import re
import shutil
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlparse

NAMESPACES = {
    "falcon": ("protected-backend", "high"),
    "lindworm": ("protected-backend", "high"),
    "policy-system": ("policy-decision", "high"),
    "ops": ("policy-enforcement", "high"),
    "security-testing": ("controlled-testing", "low"),
    "security-observability": ("security-telemetry", "high"),
}
PROJECT_LABEL = "app.kubernetes.io/part-of"
LAB_LABEL = "daneel.lab/id"
PROJECT = "project9-opa-runtime"
DNS_POD = "gate01-dns-probe"
DNS_LABEL = "daneel.lab/gate01-dns-probe"
NAME_PATTERN = re.compile(r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$")
DIGEST_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/-]*@sha256:[0-9a-f]{64}$")
VERSION_PATTERN = re.compile(r"^v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.\-]+)?$")


class CheckError(Exception):
    """A command could not establish evidence (not a denial or pass)."""


class ConfigError(Exception):
    """The approved non-secret configuration is invalid."""


def utc() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def get(obj, *keys, default=None):
    for key in keys:
        if not isinstance(obj, dict) or key not in obj:
            return default
        obj = obj[key]
    return obj


def required_str(obj, key):
    val = obj.get(key)
    if not isinstance(val, str) or not val.strip() or val.startswith("REPLACE_"):
        raise ConfigError(f"Complete configuration field: {key}")
    return val


def check_name(value, field):
    if not NAME_PATTERN.fullmatch(value):
        raise ConfigError(f"Invalid DNS-label value: {field}")
    return value


def validate_config(cfg):
    if not isinstance(cfg, dict):
        raise ConfigError("Configuration must be a JSON object (JSON is valid YAML).")
    for key in ("lab_id", "project_id", "cluster_name", "cluster_location",
                "expected_context", "expected_api_server", "expected_kube_system_uid",
                "expected_gke_cluster_id", "expected_kubectl_version",
                "expected_server_version", "foundation_review_ref",
                "ingress_review_ref", "rbac_review_ref", "dns_target", "dns_probe_image"):
        required_str(cfg, key)
    check_name(cfg["lab_id"], "lab_id")
    if cfg["lab_id"] == "replace-me":
        raise ConfigError("Use the approved lab ID, not the manifest placeholder")
    try:
        uuid.UUID(cfg["expected_kube_system_uid"])
    except ValueError as exc:
        raise ConfigError("expected_kube_system_uid must be a UUID") from exc
    endpoint = urlparse(cfg["expected_api_server"])
    if endpoint.scheme != "https" or not endpoint.hostname or endpoint.username or endpoint.password or endpoint.query or endpoint.fragment:
        raise ConfigError("expected_api_server must be the approved HTTPS API endpoint")
    if cfg["expected_context"].startswith("-"):
        raise ConfigError("expected_context cannot start with '-'")
    for key in ("project_id", "cluster_name", "cluster_location"):
        check_name(cfg[key], key)
    for key in ("expected_kubectl_version", "expected_server_version"):
        if not VERSION_PATTERN.fullmatch(cfg[key]):
            raise ConfigError(f"Pin the complete reviewed Git version: {key}")
    if cfg.get("namespace_creation") not in {"student", "instructor"}:
        raise ConfigError("namespace_creation must be student or instructor")
    if type(cfg.get("minimum_ready_nodes")) is not int or not 1 <= cfg["minimum_ready_nodes"] <= 1000:
        raise ConfigError("minimum_ready_nodes must be a positive integer")
    if type(cfg.get("dns_max_age_minutes")) is not int or not 5 <= cfg["dns_max_age_minutes"] <= 180:
        raise ConfigError("dns_max_age_minutes must be 5–180")
    if not DIGEST_PATTERN.fullmatch(cfg["dns_probe_image"]):
        raise ConfigError("dns_probe_image must be an instructor-reviewed digest-pinned image")
    target = cfg["dns_target"].rstrip(".")
    if not target.startswith("kubernetes.default.svc.") or not all(NAME_PATTERN.fullmatch(x) for x in target.split(".")):
        raise ConfigError("dns_target must be the cluster's kubernetes.default.svc.<domain> FQDN")
    for component in ("kong", "gatekeeper"):
        block = cfg.get(component)
        if not isinstance(block, dict):
            raise ConfigError(f"Missing {component} configuration")
        for key in ("namespace", "service"):
            check_name(required_str(block, key), f"{component}.{key}")
        deployments = block.get("deployments")
        if not isinstance(deployments, list) or not deployments or any(
            not isinstance(x, str) or not NAME_PATTERN.fullmatch(x) or x.startswith("REPLACE_") for x in deployments
        ) or len(set(deployments)) != len(deployments):
            raise ConfigError(f"List unique reviewed deployment names for {component}")
    if cfg["kong"].get("proxy_service_type") not in {"ClusterIP", "LoadBalancer", "NodePort"}:
        raise ConfigError("kong.proxy_service_type must match the approved existing service")
    if type(cfg["kong"].get("https_service_port")) is not int or not 1 <= cfg["kong"]["https_service_port"] <= 65535:
        raise ConfigError("kong.https_service_port must be TCP port 1–65535")
    check_name(required_str(cfg["gatekeeper"], "webhook"), "gatekeeper.webhook")
    # Never silently accept a project namespace as an existing platform namespace.
    if cfg["kong"]["namespace"] in NAMESPACES or cfg["gatekeeper"]["namespace"] in NAMESPACES:
        raise ConfigError("Existing platform namespaces must be separate from Project 9")
    return cfg


def run_command(args, timeout=25):
    try:
        p = subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CheckError("CLI unavailable or command timed out") from exc
    return p.returncode, p.stdout.strip()


def cli_text(args, timeout=25):
    rc, out = run_command(args, timeout)
    if rc:
        raise CheckError(f"CLI command returned exit code {rc}; review permissions or connectivity")
    return out


def cli_json(args, timeout=25):
    try:
        result = json.loads(cli_text(args, timeout))
        if not isinstance(result, dict):
            raise ValueError("expected object")
        return result
    except ValueError as exc:
        raise CheckError("CLI returned invalid or unexpected JSON") from exc


@dataclass
class Result:
    check_id: str
    title: str
    threat_ids: list[str]
    status: str
    detail: str
    mandatory: bool = True


class Validator:
    def __init__(self, cfg, phase):
        self.cfg = cfg
        self.phase = phase
        self.results: list[Result] = []
        self.namespace_uids = {}
        self.probe_uid = None

    def add(self, ident, title, threats, status, detail, mandatory=True):
        self.results.append(Result(ident, title, threats.split(), status, detail, mandatory))
        print(f"[{status:12}] {ident} {title}: {detail}")

    def check(self, ident, title, threats, fn, mandatory=True):
        try:
            ok, detail = fn()
            self.add(ident, title, threats, "PASS" if ok else "FAIL", detail, mandatory)
            return ok
        except (CheckError, KeyError, ValueError, TypeError, AttributeError) as exc:
            # Only expose fixed, sanitized diagnostics from CheckError.
            msg = str(exc) if isinstance(exc, CheckError) else "Unexpected response structure"
            self.add(ident, title, threats, "INCONCLUSIVE", msg, mandatory)
            return False

    def kube(self, *args):
        return ["kubectl", "--context", self.cfg["expected_context"], "--request-timeout=20s", *args]

    def kj(self, *args):
        return cli_json(self.kube(*args), 30)

    def kt(self, *args):
        return cli_text(self.kube(*args), 30)

    def context_matches(self):
        current = cli_text(["kubectl", "config", "current-context"])
        return current == self.cfg["expected_context"], "Current context matches approved context" if current == self.cfg["expected_context"] else "Wrong active context; no remote queries allowed"

    def local_endpoint(self):
        # Query only non-secret kubeconfig fields. Never dump kubeconfig.
        server = self.kt("config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}")
        insecure = self.kt("config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.insecure-skip-tls-verify}")
        ok = server == self.cfg["expected_api_server"] and insecure in ("", "false")
        return ok, "Approved HTTPS API server; certificate verification not disabled" if ok else "API endpoint mismatch or insecure TLS verification"

    def kube_identity(self):
        ns = self.kj("get", "namespace", "kube-system", "-o", "json")
        ok = get(ns, "metadata", "uid") == self.cfg["expected_kube_system_uid"]
        return ok, "Approved kube-system UID matches" if ok else "Cluster UID mismatch; stop remote queries"

    def gcp_project(self):
        current = cli_text(["gcloud", "config", "get-value", "project", "--quiet"])
        ok = current == self.cfg["project_id"]
        return ok, "Approved active GCP project" if ok else "Wrong active GCP project"

    def gke(self):
        return cli_json(["gcloud", "container", "clusters", "describe", self.cfg["cluster_name"],
                         "--project", self.cfg["project_id"], "--location", self.cfg["cluster_location"],
                         "--format=json", "--quiet"], 35)

    def cloud_identity(self, cluster):
        ok = (cluster.get("id") == self.cfg["expected_gke_cluster_id"]
              and cluster.get("name") == self.cfg["cluster_name"]
              and cluster.get("location") == self.cfg["cluster_location"]
              and cluster.get("status") == "RUNNING")
        return ok, "Approved GKE cluster ID/name/location and RUNNING state" if ok else "Cloud cluster ID/name/location/status mismatch"

    def version(self):
        obj = self.kj("version", "-o", "json")
        ok = (get(obj, "clientVersion", "gitVersion") == self.cfg["expected_kubectl_version"]
              and get(obj, "serverVersion", "gitVersion") == self.cfg["expected_server_version"])
        return ok, "Client and server match approved pins" if ok else "Version drift: review and approve new pins; do not downgrade blindly"

    def nodes(self):
        items = self.kj("get", "nodes", "-o", "json").get("items")
        if not isinstance(items, list):
            raise CheckError("Node inventory unavailable")
        ready = sum(any(c.get("type") == "Ready" and c.get("status") == "True"
                        for c in get(n, "status", "conditions", default=[]))
                    and not get(n, "spec", "unschedulable", default=False) for n in items)
        all_ready = bool(items) and all(any(c.get("type") == "Ready" and c.get("status") == "True"
                                           for c in get(n, "status", "conditions", default=[])) for n in items)
        return all_ready and ready >= self.cfg["minimum_ready_nodes"], f"{ready} Ready/schedulable of {len(items)} nodes; minimum {self.cfg['minimum_ready_nodes']}"

    def cni(self, cluster):
        datapath = get(cluster, "networkConfig", "datapathProvider")
        classic = get(cluster, "networkPolicy", "enabled")
        if datapath == "ADVANCED_DATAPATH":
            return True, "GKE Dataplane V2 configured; Gate 10 must prove actual enforcement"
        if classic is True and get(cluster, "addonsConfig", "networkPolicyConfig", "disabled") is True:
            return False, "Legacy NetworkPolicy configuration conflicts with disabled add-on"
        if classic is True:
            return True, "GKE NetworkPolicy configured; Gate 10 must prove actual enforcement"
        if datapath == "LEGACY_DATAPATH" or classic is False:
            return False, "No confirmed configured NetworkPolicy capability"
        raise CheckError("NetworkPolicy configuration not recognizable; instructor review required")

    def deployment(self, ns, name):
        d = self.kj("get", "deployment", name, "-n", ns, "-o", "json")
        desired = get(d, "spec", "replicas", default=1)
        observed = get(d, "status", "observedGeneration", default=-1)
        generation = get(d, "metadata", "generation", default=0)
        available = get(d, "status", "availableReplicas", default=0)
        updated = get(d, "status", "updatedReplicas", default=0)
        ready = get(d, "status", "readyReplicas", default=0)
        ok = desired > 0 and observed >= generation and all(x == desired for x in (available, ready, updated))
        return ok, f"{available}/{desired} available, {updated}/{desired} updated; generation observed={observed >= generation}"

    def service(self, ns, name, component):
        svc = self.kj("get", "service", name, "-n", ns, "-o", "json")
        if component == "kong":
            ports = get(svc, "spec", "ports", default=[])
            expected = self.cfg["kong"]
            ok = (get(svc, "spec", "type") == expected["proxy_service_type"]
                  and any(p.get("port") == expected["https_service_port"] and p.get("protocol", "TCP") == "TCP" for p in ports))
        else:
            ok = get(svc, "spec", "type") == "ClusterIP"
        slices = self.kj("get", "endpointslices.discovery.k8s.io", "-n", ns,
                         "-l", f"kubernetes.io/service-name={name}", "-o", "json")
        items = slices.get("items")
        if not isinstance(items, list):
            raise CheckError("Service endpoint inventory unavailable")
        # Count only ready, non-terminating addresses, not every endpoint.
        ready = sum(len(e.get("addresses", [])) for s in items for e in s.get("endpoints", [])
                    if get(e, "conditions", "ready") is True and get(e, "conditions", "terminating") is not True)
        return ok and ready > 0, f"Expected service type/port={ok}; {ready} ready endpoint addresses (not proof of ingress or policy enforcement)"

    def webhook(self):
        g = self.cfg["gatekeeper"]
        obj = self.kj("get", "validatingwebhookconfiguration", g["webhook"], "-o", "json")
        hooks = obj.get("webhooks")
        if not isinstance(hooks, list):
            raise CheckError("Webhook inventory unavailable")
        matched = sum(get(w, "clientConfig", "service", "namespace") == g["namespace"] and
                      get(w, "clientConfig", "service", "name") == g["service"] for w in hooks)
        return matched > 0, f"{matched} webhook(s) point to approved Gatekeeper service; actual admission behavior not tested here"

    def namespace(self, name):
        out = self.kt("get", "namespace", name, "--ignore-not-found", "-o", "json")
        if not out:
            if self.phase == "preflight":
                return True, "Absent; may be created after preflight and ownership review"
            return False, "Missing required project namespace"
        try:
            n = json.loads(out)
        except ValueError as exc:
            raise CheckError("Malformed namespace response") from exc
        expected = {PROJECT_LABEL: PROJECT, LAB_LABEL: self.cfg["lab_id"],
                    "environment": "lab", "purpose": NAMESPACES[name][0], "trust-level": NAMESPACES[name][1]}
        labels = get(n, "metadata", "labels", default={})
        ok = (get(n, "status", "phase") == "Active" and not get(n, "metadata", "deletionTimestamp")
              and all(labels.get(k) == v for k, v in expected.items()) and bool(get(n, "metadata", "uid")))
        if ok:
            self.namespace_uids[name] = get(n, "metadata", "uid")
        return ok, ("Active, expected labels; instructor must confirm ownership" if ok else "Existing namespace mismatch/terminating; STOP: do not adopt or relabel")

    def can_i(self, verb, resource, ns=None):
        base, sep, subresource = resource.partition("/")
        args = ["auth", "can-i", verb, base]
        if sep:
            args.append(f"--subresource={subresource}")
        if ns:
            args += ["-n", ns]
        rc, out = run_command(self.kube(*args), 30)
        if (rc, out.lower()) == (0, "yes"):
            return True, f"Current deployer can {verb} {resource}" + (f" in {ns}" if ns else "")
        if rc in (0, 1) and out.lower() == "no":
            return False, f"Current deployer cannot {verb} {resource}" + (f" in {ns}" if ns else "")
        raise CheckError("Authorization review inconclusive; do not infer denial from CLI failure")

    def dns(self):
        p = self.kj("get", "pod", DNS_POD, "-n", "security-testing", "-o", "json")
        self.probe_uid = get(p, "metadata", "uid")
        if not self.probe_uid:
            raise CheckError("Probe UID unavailable")
        labels = get(p, "metadata", "labels", default={})
        c = get(p, "spec", "containers", default=[])
        statuses = get(p, "status", "containerStatuses", default=[])
        if len(c) != 1 or len(statuses) != 1:
            return False, "Unexpected probe container count"
        if (labels.get(PROJECT_LABEL) != PROJECT or labels.get(LAB_LABEL) != self.cfg["lab_id"] or labels.get(DNS_LABEL) != "true"
                or get(p, "spec", "restartPolicy") != "Never"
                or get(p, "spec", "hostNetwork", default=False) is not False
                or get(p, "spec", "hostPID", default=False) is not False
                or get(p, "spec", "hostIPC", default=False) is not False
                or get(p, "spec", "initContainers", default=[])
                or get(p, "spec", "ephemeralContainers", default=[])
                or get(p, "spec", "securityContext", "runAsNonRoot") is not True
                or get(c[0], "securityContext", "allowPrivilegeEscalation") is not False
                or get(c[0], "securityContext", "readOnlyRootFilesystem") is not True
                or "ALL" not in get(c[0], "securityContext", "capabilities", "drop", default=[])
                or c[0].get("image") != self.cfg["dns_probe_image"]
                or c[0].get("command") != ["nslookup", self.cfg["dns_target"]]
                or get(p, "spec", "automountServiceAccountToken") is not False
                or get(p, "status", "phase") != "Succeeded"
                or get(statuses[0], "state", "terminated", "exitCode") != 0
                or get(statuses[0], "restartCount", default=0) != 0):
            return False, "Probe labels/image/command/security/completion differ from approved contract"
        finished = get(statuses[0], "state", "terminated", "finishedAt")
        if not isinstance(finished, str):
            raise CheckError("Probe completion timestamp missing")
        age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(finished.replace("Z", "+00:00"))).total_seconds()
        if age < -60 or age > self.cfg["dns_max_age_minutes"] * 60:
            return False, "Probe result is stale or clock skewed; rerun approved probe"
        svc = self.kj("get", "service", "kubernetes", "-n", "default", "-o", "json")
        ips = get(svc, "spec", "clusterIPs", default=[]) or [get(svc, "spec", "clusterIP")]
        expected = {str(ipaddress.ip_address(x)) for x in ips if x and x != "None"}
        if not expected:
            raise CheckError("API Service ClusterIP unavailable")
        logs = self.kt("logs", DNS_POD, "-n", "security-testing", "-c", c[0]["name"], "--tail=50", "--limit-bytes=8192")
        # BusyBox nslookup: only consider answer lines after the requested name,
        # not the DNS server's own address printed at the start.
        seen = False
        answers = set()
        for line in logs.splitlines():
            m = re.match(r"^\s*Name:\s*(\S+)\s*$", line, re.IGNORECASE)
            if m:
                seen = m[1].rstrip(".").lower() == self.cfg["dns_target"].rstrip(".").lower()
            a = re.match(r"^\s*Address(?:\s+\d+)?:\s*(\S+)", line, re.IGNORECASE)
            if seen and a:
                try:
                    answers.add(str(ipaddress.ip_address(a[1])))
                except ValueError:
                    continue
        ok = bool(expected & answers)
        return ok, "Fresh approved probe resolved Kubernetes Service to matching ClusterIP" if ok else "Probe output did not demonstrate expected service address"

    def run(self):
        if not self.check("G01-01", "Required CLIs", "TM-031",
                          lambda: (all(shutil.which(x) for x in ("kubectl", "gcloud")), "kubectl and gcloud available" if all(shutil.which(x) for x in ("kubectl", "gcloud")) else "Install approved CLI versions")):
            return
        # Fail fast before any remote Kubernetes calls on a wrong local context.
        if not self.check("G01-02", "Active Kubernetes context", "TM-031", self.context_matches):
            return
        if not self.check("G01-03", "Local endpoint and TLS", "TM-003 TM-031", self.local_endpoint):
            return
        if not self.check("G01-04", "Active GCP project", "TM-031", self.gcp_project):
            return
        try:
            cluster = self.gke()
        except CheckError as exc:
            self.add("G01-05", "GKE cluster identity", "TM-031", "INCONCLUSIVE", str(exc))
            return
        if not self.check("G01-05", "GKE cluster identity", "TM-031", lambda: self.cloud_identity(cluster)):
            return
        if not self.check("G01-06", "Kubernetes cluster UID", "TM-031", self.kube_identity):
            return
        self.check("G01-07", "Version pins", "TM-026", self.version)
        self.check("G01-08", "Node readiness", "TM-028", self.nodes)
        self.check("G01-09", "Configured NetworkPolicy capability", "TM-028", lambda: self.cni(cluster))
        for component in ("kong", "gatekeeper"):
            block = self.cfg[component]
            prefix = "G01-10" if component == "kong" else "G01-11"
            for index, name in enumerate(block["deployments"], 1):
                self.check(f"{prefix}D{index}", f"{component} Deployment {name}", "TM-006 TM-028",
                           lambda ns=block["namespace"], n=name: self.deployment(ns, n))
            self.check(f"{prefix}S", f"{component} Service and endpoints", "TM-004 TM-028",
                       lambda b=block, c=component: self.service(b["namespace"], b["service"], c))
        self.check("G01-12", "Gatekeeper webhook reference", "TM-006 TM-026", self.webhook)
        for index, name in enumerate(NAMESPACES, 1):
            self.check(f"G01-13.{index}", f"Namespace {name}", "TM-006 TM-031", lambda n=name: self.namespace(n))
        if self.phase == "preflight" and self.cfg["namespace_creation"] == "student" and len(self.namespace_uids) < len(NAMESPACES):
            self.check("G01-14", "Namespace creation permission", "TM-025 TM-031", lambda: self.can_i("create", "namespaces"))
        if self.phase == "final":
            checks = [("create", "deployments.apps", n) for n in ("falcon", "lindworm")]
            checks += [("create", "services", n) for n in ("falcon", "lindworm")]
            checks += [("get", "pods/log", "security-testing")]
            for idx, (verb, res, ns) in enumerate(checks, 1):
                self.check(f"G01-15.{idx}", f"Gate 02/DNS operator permission {idx}", "TM-025 TM-027",
                           lambda v=verb, r=res, n=ns: self.can_i(v, r, n))
            self.check("G01-16", "Live DNS proof from approved completed pod", "TM-028", self.dns)
        else:
            self.add("G01-16", "Live DNS proof", "TM-028", "DEFERRED", "Mandatory in final phase, not preflight", False)
        self.add("G01-M01", "Human foundation, ingress and restricted RBAC review", "TM-003 TM-006 TM-025 TM-027 TM-031",
                 "REVIEW", "Review references supplied; validator cannot authenticate reviewer or prove review conclusions. Instructor sign-off required.", False)
        self.add("G01-M02", "Actual NetworkPolicy enforcement", "TM-028", "DEFERRED",
                 "Traffic isolation is proved in Gate 10, not by configuration alone.", False)


def report(validator, output_root):
    run_id = f"gate01-{validator.cfg['lab_id']}-{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"
    out = output_root / run_id
    out.mkdir(parents=True, exist_ok=False)
    results = [asdict(x) for x in validator.results]
    unknown = not results or any(x["mandatory"] and x["status"] == "INCONCLUSIVE" for x in results)
    failing = any(x["mandatory"] and x["status"] == "FAIL" for x in results)
    status = "FAIL" if failing else "INCONCLUSIVE" if unknown else "PASS"
    metadata = {
        "run_id": run_id, "gate": "01", "jira_epic": "KONG-2", "lab_id": validator.cfg["lab_id"],
        "timestamp": utc(), "phase": validator.phase, "scope": "automated readiness checks only",
        "namespace_uids": validator.namespace_uids, "dns_probe_uid": validator.probe_uid, "manual_signoff_required": True,
        "policy_revision": None, "python_version": sys.version.split()[0],
        "validator_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "configuration_sha256": hashlib.sha256(json.dumps(validator.cfg, sort_keys=True).encode()).hexdigest(),
        "approved_kubernetes_versions": {"client": validator.cfg["expected_kubectl_version"], "server": validator.cfg["expected_server_version"]},
    }
    (out / "run-metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    (out / "gate-results.json").write_text(json.dumps({"status": status, "checks": results, "manual_signoff_required": True}, indent=2) + "\n", encoding="utf-8")
    lines = ["# Gate 01 environment validation", "", f"Run: {run_id}", f"Phase: {validator.phase}",
             f"Automated status: **{status}**", "", "Instructor sign-off remains required.", "",
             "| Check | Status | Detail |", "|---|---|---|"]
    for x in results:
        detail = x["detail"].replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {x['check_id']} | {x['status']} | {detail} |")
    (out / "gate-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    suite = ET.Element("testsuite", name="gate01", tests=str(len(results)),
                       failures=str(sum(x["status"] == "FAIL" for x in results)),
                       errors=str(sum(x["status"] == "INCONCLUSIVE" for x in results)),
                       skipped=str(sum(x["status"] in {"DEFERRED", "REVIEW"} for x in results)))
    for x in results:
        case = ET.SubElement(suite, "testcase", classname="gate01", name=x["check_id"])
        if x["status"] == "FAIL":
            ET.SubElement(case, "failure", message=x["detail"])
        elif x["status"] == "INCONCLUSIVE":
            ET.SubElement(case, "error", message=x["detail"])
        elif x["status"] in {"DEFERRED", "REVIEW"}:
            ET.SubElement(case, "skipped", message=x["detail"])
        else:
            ET.SubElement(case, "system-out").text = x["detail"]
    ET.ElementTree(suite).write(out / "junit.xml", encoding="utf-8", xml_declaration=True)
    files = ["run-metadata.json", "gate-results.json", "gate-report.md", "junit.xml"]
    (out / "sha256-manifest.txt").write_text("".join(f"{hashlib.sha256((out / n).read_bytes()).hexdigest()}  {n}\n" for n in files), encoding="utf-8")
    print(f"\nAutomated {validator.phase}: {status}; instructor sign-off still required.\nEvidence: {out}")
    return 1 if failing else 2 if unknown else 0


def main(argv=None):
    root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=root / "requirements/lab-config.local.yaml")
    parser.add_argument("--phase", choices=("preflight", "final"), required=True)
    parser.add_argument("--evidence-dir", type=Path, default=root / "evidence")
    args = parser.parse_args(argv)
    try:
        cfg = validate_config(json.loads(args.config.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError, ConfigError) as exc:
        print(f"INCONCLUSIVE: configuration missing or invalid: {exc if isinstance(exc, ConfigError) else 'read/parse failure; use the provided JSON-format YAML template'}", file=sys.stderr)
        return 2
    v = Validator(cfg, args.phase)
    v.run()
    try:
        return report(v, args.evidence_dir)
    except OSError:
        print("INCONCLUSIVE: unable to persist evidence; do not advance", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
