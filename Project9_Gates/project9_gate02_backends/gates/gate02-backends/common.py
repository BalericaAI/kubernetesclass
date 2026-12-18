"""Gate 02 shared configuration/evidence utilities. No cluster writes."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path
from uuid import UUID

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("gate01_validate", ROOT/"gates/gate01-environment/validate.py")
g1 = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = g1
spec.loader.exec_module(g1)
probe_spec = importlib.util.spec_from_file_location("gate02_probe", ROOT/"tests/integration/gate02_probe.py")
probe = importlib.util.module_from_spec(probe_spec)
probe_spec.loader.exec_module(probe)

FILES = {"run-metadata.json", "gate-results.json", "gate-report.md", "junit.xml"}
G2_FILES = FILES | {"sanitized-events.jsonl"}
PROBE_POD = "gate02-backend-probe"
PROJECT_LABEL = "app.kubernetes.io/part-of"
LAB_LABEL = "daneel.lab/id"
PROJECT = "project9-opa-runtime"
DIGEST_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/-]*@sha256:[0-9a-f]{64}$")
RUN_RE = re.compile(r"^[a-zA-Z0-9-]{1,160}$")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def config_hash(cfg):
    return sha(json.dumps(cfg, sort_keys=True).encode())


def load_configs(lab_path, gate_path):
    lab = g1.validate_config(json.loads(lab_path.read_text(encoding="utf-8")))
    cfg = json.loads(gate_path.read_text(encoding="utf-8"))
    if not isinstance(cfg, dict):
        raise g1.ConfigError("Gate 02 config must be an object")
    for key in ("gate01_run_id", "gate01_acceptance_ref", "kingdoms_image", "python_base_image", "image_review_ref"):
        g1.required_str(cfg, key)
    if not RUN_RE.fullmatch(cfg["gate01_run_id"]) or not cfg["gate01_run_id"].startswith(f"gate01-{lab['lab_id']}-"):
        raise g1.ConfigError("Expected the accepted Gate 01 run ID for this lab")
    for key in ("kingdoms_image", "python_base_image"):
        if not DIGEST_RE.fullmatch(cfg[key]):
            raise g1.ConfigError(f"Use approved immutable image digest: {key}")
    if type(cfg.get("maximum_probe_age_minutes")) is not int or not 5 <= cfg["maximum_probe_age_minutes"] <= 180:
        raise g1.ConfigError("maximum_probe_age_minutes must be 5–180")
    return lab, cfg


def verify_run(root, run, expected_files, required_ids=None):
    if not RUN_RE.fullmatch(run):
        raise g1.CheckError("Invalid evidence run identifier")
    path = root / run
    try:
        entries = {}
        for line in (path/"sha256-manifest.txt").read_text(encoding="utf-8").splitlines():
            digest, sep, name = line.partition("  ")
            if not sep or name not in expected_files or name in entries or not re.fullmatch(r"[a-f0-9]{64}", digest):
                raise g1.CheckError("Unexpected evidence digest manifest")
            entries[name] = digest
        if set(entries) != expected_files or any(sha((path/n).read_bytes()) != h for n,h in entries.items()):
            raise g1.CheckError("Missing or modified evidence file")
        meta = json.loads((path/"run-metadata.json").read_text())
        report = json.loads((path/"gate-results.json").read_text())
        if meta.get("run_id") != run or report.get("status") != "PASS":
            raise g1.CheckError("Prerequisite run is not a passing run")
        mandatory = [x for x in report["checks"] if x["mandatory"]]
        if (not mandatory or any(x["status"] != "PASS" for x in mandatory)
                or (required_ids and not required_ids.issubset({x["check_id"] for x in mandatory}))):
            raise g1.CheckError("Prerequisite mandatory checks did not all pass")
        return meta
    except (OSError, KeyError, TypeError, AttributeError, ValueError) as exc:
        raise g1.CheckError("Prerequisite evidence unavailable or malformed") from exc


def gate01_metadata(evidence_root, lab, cfg):
    needed = {f"G01-{n:02}" for n in range(1,10)} | {"G01-10S","G01-11S","G01-12","G01-16"}
    needed |= {f"G01-10D{i}" for i in range(1,len(lab["kong"]["deployments"])+1)}
    needed |= {f"G01-11D{i}" for i in range(1,len(lab["gatekeeper"]["deployments"])+1)}
    needed |= {f"G01-13.{i}" for i in range(1,7)} | {f"G01-15.{i}" for i in range(1,6)}
    meta = verify_run(evidence_root, cfg["gate01_run_id"], FILES, needed)
    if (meta.get("gate") != "01" or meta.get("phase") != "final" or meta.get("lab_id") != lab["lab_id"]
            or meta.get("configuration_sha256") != config_hash(lab)):
        raise g1.CheckError("Gate 01 evidence does not match this lab/configuration/final phase")
    uids = meta.get("namespace_uids")
    if not isinstance(uids, dict) or any(not probe.canonical_uuid(uids.get(n)) for n in ("falcon","lindworm","security-testing")):
        raise g1.CheckError("Accepted Gate 01 namespace UIDs missing")
    return meta


def labels(resource, lab):
    return {PROJECT_LABEL: PROJECT, LAB_LABEL: lab["lab_id"],
            "app.kubernetes.io/name": resource, "app.kubernetes.io/component": "backend"}


def probe_labels(lab):
    return {PROJECT_LABEL: PROJECT, LAB_LABEL: lab["lab_id"], "app.kubernetes.io/name": PROBE_POD}


def matches(actual, expected):
    return isinstance(actual, dict) and all(actual.get(k) == v for k,v in expected.items())


def load_plan(path, lab, cfg):
    try:
        plan = json.loads(path.read_text())
        if (not isinstance(plan, dict) or not probe.canonical_uuid(plan.get("probe_run_id"))
                or plan.get("lab_config_sha256") != config_hash(lab)
                or plan.get("gate02_config_sha256") != config_hash(cfg)
                or plan.get("probe_script_sha256") != sha((ROOT/"tests/integration/gate02_probe.py").read_bytes())):
            raise g1.CheckError("Render plan is stale or does not match approved config/source")
        return plan
    except (OSError, ValueError) as exc:
        raise g1.CheckError("Render plan unavailable") from exc
