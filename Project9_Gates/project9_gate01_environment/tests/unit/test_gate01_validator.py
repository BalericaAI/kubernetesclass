"""Gate 01 checker tests. All Kubernetes and gcloud responses are synthetic."""
from __future__ import annotations

import datetime as dt
import importlib.util
import json
import sys
import tempfile
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "gates/gate01-environment/validate.py"
spec = importlib.util.spec_from_file_location("gate01_validate", MODULE)
v = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = v
spec.loader.exec_module(v)


def config():
    return {
        "lab_id": "lab-07", "project_id": "example-project", "cluster_name": "student-cluster",
        "cluster_location": "us-central1", "expected_context": "gke_test",
        "expected_api_server": "https://192.0.2.1", "expected_kube_system_uid": "11111111-2222-4333-8444-555555555555",
        "expected_gke_cluster_id": "gke-id-synthetic",
        "expected_kubectl_version": "v1.33.5", "expected_server_version": "v1.33.5-gke.100",
        "minimum_ready_nodes": 1, "namespace_creation": "student",
        "foundation_review_ref": "review-example", "ingress_review_ref": "review-example", "rbac_review_ref": "review-example",
        "kong": {"namespace": "kong", "deployments": ["kong-proxy"], "service": "kong-proxy", "proxy_service_type": "ClusterIP", "https_service_port": 443},
        "gatekeeper": {"namespace": "gatekeeper-system", "deployments": ["gatekeeper-controller-manager"], "service": "gatekeeper-webhook-service", "webhook": "gatekeeper-validating-webhook-configuration"},
        "dns_target": "kubernetes.default.svc.cluster.local",
        "dns_probe_image": "example.invalid/busybox@sha256:" + "a"*64,
        "dns_max_age_minutes": 60,
    }


class SimulatedCLI:
    def __init__(self, cfg):
        self.c = cfg
        self.calls = []
        self.context = cfg["expected_context"]
        self.endpoint = cfg["expected_api_server"]
        self.insecure = "false"
        self.uid = cfg["expected_kube_system_uid"]
        self.collision = False
        self.namespaces_absent = False
        self.opa_cni = True
        self.dns_answer = "10.52.0.1"
        self.dns_old = False
        self.dns_exit = 0
        self.deployment_ready = True
        self.deny_permission = False
        self.permission_error = False
        self.cloud_error = False

    def __call__(self, args, timeout=25):
        self.calls.append(args)
        c = self.c
        if args[0] == "gcloud":
            if args[1] == "config":
                return 0, c["project_id"]
            if self.cloud_error:
                return 1, ""
            return 0, json.dumps({"id": c["expected_gke_cluster_id"], "name": c["cluster_name"],
                                  "location": c["cluster_location"], "status": "RUNNING",
                                  "networkConfig": {"datapathProvider": "ADVANCED_DATAPATH" if self.opa_cni else "LEGACY_DATAPATH"},
                                  "networkPolicy": {"enabled": False}})
        if args[1:3] == ["config", "current-context"]:
            return 0, self.context
        a = args[4:]
        if a[:2] == ["config", "view"]:
            return 0, self.insecure if "insecure-skip" in a[-1] else self.endpoint
        if a[0] == "version":
            return 0, json.dumps({"clientVersion": {"gitVersion": c["expected_kubectl_version"]},
                                  "serverVersion": {"gitVersion": c["expected_server_version"]}})
        if a[:2] == ["auth", "can-i"]:
            if self.permission_error:
                return 1, "not authorized to perform review"
            return (1, "no") if self.deny_permission else (0, "yes")
        if a[0] == "logs":
            return 0, f"Server: 10.52.0.10\nAddress: 10.52.0.10:53\nName: {c['dns_target']}\nAddress: {self.dns_answer}\n"
        if a[0] != "get":
            raise AssertionError(f"unexpected non-read command: {a}")
        resource = a[1]
        if resource == "namespace":
            name = a[2]
            if name == "kube-system":
                obj = {"metadata": {"uid": self.uid}}
            elif self.namespaces_absent:
                return 0, ""
            else:
                purpose, trust = v.NAMESPACES[name]
                obj = {"metadata": {"uid": f"uid-{name}", "labels": {
                       v.PROJECT_LABEL: v.PROJECT, v.LAB_LABEL: "other-lab" if self.collision and name == "falcon" else c["lab_id"],
                       "environment": "lab", "purpose": purpose, "trust-level": trust}}, "status": {"phase": "Active"}}
        elif resource == "nodes":
            obj = {"items": [{"status": {"conditions": [{"type": "Ready", "status": "True"}]}}]}
        elif resource == "deployment":
            count = 1 if self.deployment_ready else 0
            obj = {"metadata": {"generation": 1}, "spec": {"replicas": 1},
                   "status": {"observedGeneration": 1, "availableReplicas": count, "updatedReplicas": 1, "readyReplicas": count}}
        elif resource == "service":
            if a[2] == "kubernetes":
                obj = {"spec": {"clusterIP": "10.52.0.1", "clusterIPs": ["10.52.0.1"]}}
            else:
                obj = {"spec": {"type": "ClusterIP", "ports": [{"port": 443, "protocol": "TCP"}]}}
        elif resource == "endpointslices.discovery.k8s.io":
            obj = {"items": [{"endpoints": [{"addresses": ["10.48.0.10"], "conditions": {"ready": True}}]}]}
        elif resource == "validatingwebhookconfiguration":
            obj = {"webhooks": [{"clientConfig": {"service": {"namespace": c["gatekeeper"]["namespace"], "name": c["gatekeeper"]["service"]}}}]}
        elif resource == "pod":
            age = dt.timedelta(hours=2 if self.dns_old else 0, minutes=1)
            finished = (dt.datetime.now(dt.timezone.utc)-age).isoformat()
            obj = {"metadata": {"uid": "synthetic-probe-uid", "labels": {v.PROJECT_LABEL: v.PROJECT, v.LAB_LABEL: c["lab_id"], v.DNS_LABEL: "true"}},
                   "spec": {"restartPolicy": "Never", "automountServiceAccountToken": False, "securityContext": {"runAsNonRoot": True},
                            "containers": [{"name": "dns", "image": c["dns_probe_image"], "command": ["nslookup", c["dns_target"]],
                                            "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}}]},
                   "status": {"phase": "Succeeded", "containerStatuses": [{"restartCount": 0, "state": {"terminated": {"exitCode": self.dns_exit, "finishedAt": finished}}}]}}
        else:
            raise AssertionError(f"unexpected read: {a}")
        return 0, json.dumps(obj)


class TestGate01(unittest.TestCase):
    def setUp(self):
        self.cfg = v.validate_config(config())
        self.cli = SimulatedCLI(self.cfg)

    def run_case(self, phase="final"):
        with patch.object(v, "run_command", self.cli), patch.object(v.shutil, "which", return_value="/fake"):
            checker = v.Validator(self.cfg, phase)
            checker.run()
        return checker

    def status(self, checker, ident):
        return next(r.status for r in checker.results if r.check_id == ident)

    def test_template_rejected(self):
        with self.assertRaises(v.ConfigError):
            v.validate_config(json.loads((ROOT/"requirements/lab-config.example.yaml").read_text()))

    def test_final_healthy_and_evidence(self):
        chk = self.run_case()
        self.assertTrue(all(x.status == "PASS" for x in chk.results if x.mandatory))
        self.assertEqual(len(chk.namespace_uids), 6)
        self.assertTrue(any("--subresource=log" in call for call in self.cli.calls))
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(v.report(chk, Path(d)), 0)
            folder = next(Path(d).iterdir())
            self.assertEqual(len((folder/"sha256-manifest.txt").read_text().splitlines()), 4)
            self.assertTrue((folder/"junit.xml").exists())
            self.assertTrue(json.loads((folder/"gate-results.json").read_text())["manual_signoff_required"])

    def test_render_local_only_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            cfg = base / "config.yaml"
            cfg.write_text(json.dumps(self.cfg), encoding="utf-8")
            out = base / "rendered"
            args = [sys.executable, str(ROOT/"gates/gate01-environment/render.py"), "--config", str(cfg), "--output", str(out)]
            completed = subprocess.run(args, capture_output=True, text=True)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(len(list(out.rglob("*.yaml"))), 7)
            self.assertIn("daneel.lab/id: lab-07", (out/"namespaces/falcon.yaml").read_text())
            self.assertIn(self.cfg["dns_probe_image"], (out/"testing/gate01-dns-probe.yaml").read_text())
            self.assertEqual(subprocess.run(args, capture_output=True).returncode, 2)

    def test_wrong_context_stops_before_remote_calls(self):
        self.cli.context = "wrong"
        chk = self.run_case()
        self.assertEqual(self.status(chk, "G01-02"), "FAIL")
        self.assertEqual(self.cli.calls, [["kubectl", "config", "current-context"]])

    def test_wrong_endpoint_stops_before_cloud_or_remote_calls(self):
        self.cli.endpoint = "https://192.0.2.2"
        chk = self.run_case()
        self.assertEqual(self.status(chk, "G01-03"), "FAIL")
        self.assertTrue(all(x[0]=="kubectl" and "config" in x for x in self.cli.calls))

    def test_insecure_tls_stops(self):
        self.cli.insecure = "true"
        self.assertEqual(self.status(self.run_case(), "G01-03"), "FAIL")

    def test_cloud_unavailable_is_inconclusive_and_stops(self):
        self.cli.cloud_error = True
        chk = self.run_case()
        self.assertEqual(self.status(chk, "G01-05"), "INCONCLUSIVE")
        self.assertFalse(any("get" in x and x[0]=="kubectl" for x in self.cli.calls))

    def test_wrong_cluster_uid_stops(self):
        self.cli.uid = "wrong"
        chk = self.run_case()
        self.assertEqual(self.status(chk, "G01-06"), "FAIL")
        self.assertFalse(any("nodes" in x for x in self.cli.calls))

    def test_namespace_collision_fails(self):
        self.cli.collision = True
        self.assertEqual(self.status(self.run_case(), "G01-13.1"), "FAIL")

    def test_preflight_missing_namespaces_ok_final_not(self):
        self.cli.namespaces_absent = True
        chk = self.run_case("preflight")
        self.assertEqual(self.status(chk, "G01-13.1"), "PASS")
        self.assertEqual(self.status(chk, "G01-16"), "DEFERRED")
        self.assertEqual(self.status(self.run_case(), "G01-13.1"), "FAIL")

    def test_cni_disabled_fails(self):
        self.cli.opa_cni = False
        self.assertEqual(self.status(self.run_case(), "G01-09"), "FAIL")

    def test_missing_ready_deployment_fails(self):
        self.cli.deployment_ready = False
        self.assertEqual(self.status(self.run_case(), "G01-10D1"), "FAIL")

    def test_dns_wrong_answer_fails(self):
        self.cli.dns_answer = "10.52.0.99"
        self.assertEqual(self.status(self.run_case(), "G01-16"), "FAIL")

    def test_dns_stale_fails(self):
        self.cli.dns_old = True
        self.assertEqual(self.status(self.run_case(), "G01-16"), "FAIL")

    def test_dns_exit_nonzero_fails(self):
        self.cli.dns_exit = 1
        self.assertEqual(self.status(self.run_case(), "G01-16"), "FAIL")

    def test_permission_no_vs_review_error(self):
        self.cli.deny_permission = True
        self.assertEqual(self.status(self.run_case(), "G01-15.1"), "FAIL")
        self.cli.permission_error = True
        self.assertEqual(self.status(self.run_case(), "G01-15.1"), "INCONCLUSIVE")

    def test_fail_and_inconclusive_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            self.cli.context = "wrong"
            self.assertEqual(v.report(self.run_case(), Path(d)), 1)
            self.cli.context = self.cfg["expected_context"]
            self.cli.cloud_error = True
            self.assertEqual(v.report(self.run_case(), Path(d)), 2)


if __name__ == "__main__":
    unittest.main()
