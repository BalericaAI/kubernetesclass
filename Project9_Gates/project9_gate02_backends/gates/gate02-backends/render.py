#!/usr/bin/env python3
"""Render six backend manifests and one temporary probe locally; no cluster calls."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from uuid import uuid4

from common import ROOT, g1, load_configs, gate01_metadata, config_hash, sha


def render(lab_path, gate_path, output, evidence):
    lab, cfg = load_configs(lab_path, gate_path)
    gate01_metadata(evidence, lab, cfg)
    run_id = str(uuid4())
    domain = lab["dns_target"].rstrip(".").removeprefix("kubernetes.default.svc.")
    script = (ROOT/"tests/integration/gate02_probe.py").read_text(encoding="utf-8")
    payload = {}
    for resource in ("falcon", "lindworm"):
        for suffix in ("sa", "deployment", "service"):
            name = f"{resource}-{suffix}.yaml"
            data = (ROOT/"manifests/kingdoms"/name).read_text()
            data = data.replace("daneel.lab/id: replace-me", "daneel.lab/id: "+lab["lab_id"])
            data = data.replace("REPLACE_KINGDOMS_IMAGE_DIGEST", cfg["kingdoms_image"])
            payload[Path("kingdoms")/name] = data
    data = (ROOT/"manifests/testing/gate02-backend-probe.yaml").read_text()
    for token, replacement in {
        "daneel.lab/id: replace-me": "daneel.lab/id: "+lab["lab_id"],
        "REPLACE_KINGDOMS_IMAGE_DIGEST": cfg["kingdoms_image"], "REPLACE_PROBE_SCRIPT_JSON": json.dumps(script, ensure_ascii=True),
        "REPLACE_PROBE_RUN_ID": run_id, "REPLACE_CLUSTER_DOMAIN": domain,
    }.items():
        if data.count(token) != 1:
            raise g1.ConfigError("Unexpected probe template")
        data = data.replace(token, replacement)
    payload[Path("testing/gate02-backend-probe.yaml")] = data
    if any("replace-me" in s or "REPLACE_" in s for s in payload.values()):
        raise g1.ConfigError("Unresolved rendering placeholder")
    plan = {"probe_run_id": run_id, "lab_config_sha256": config_hash(lab),
            "gate02_config_sha256": config_hash(cfg), "probe_script_sha256": sha(script.encode())}
    output.mkdir(parents=True, exist_ok=False)
    for rel, data in payload.items():
        dst = output/rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(data, encoding="utf-8")
    (output/"plan.json").write_text(json.dumps(plan, indent=2)+"\n")
    return len(payload)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--lab-config", type=Path, default=ROOT/"requirements/lab-config.local.yaml")
    p.add_argument("--config", type=Path, default=ROOT/"build/gate02-config.local.yaml")
    p.add_argument("--output", type=Path, default=ROOT/"build/gate02")
    p.add_argument("--evidence-dir", type=Path, default=ROOT/"evidence")
    a = p.parse_args()
    try:
        count = render(a.lab_config, a.config, a.output, a.evidence_dir)
    except (OSError, ValueError, TypeError, g1.ConfigError, g1.CheckError) as exc:
        print("Rendering failed: check configuration, accepted evidence and new output path; no cluster changes made.", file=sys.stderr)
        return 2
    print(f"Rendered {count} manifests in {a.output}. Review before creating resources.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
