#!/usr/bin/env python3
"""Render reviewed non-secret configuration to ignored local manifests. No cluster calls."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

from validate import ConfigError, NAMESPACES, validate_config


def render(root, config_path, output):
    cfg = validate_config(json.loads(config_path.read_text(encoding="utf-8")))
    payload = {}
    for name in NAMESPACES:
        content = (root / "manifests/namespaces" / f"{name}.yaml").read_text(encoding="utf-8")
        if content.count("daneel.lab/id: replace-me") != 1:
            raise ConfigError(f"Unexpected namespace template: {name}")
        payload[Path("namespaces") / f"{name}.yaml"] = content.replace("daneel.lab/id: replace-me", "daneel.lab/id: " + cfg["lab_id"])
    dns = (root / "manifests/testing/gate01-dns-probe.yaml").read_text(encoding="utf-8")
    substitutions = {"daneel.lab/id: replace-me": "daneel.lab/id: " + cfg["lab_id"],
                     "REPLACE_APPROVED_BUSYBOX_IMAGE_WITH_SHA256_DIGEST": cfg["dns_probe_image"],
                     "REPLACE_DNS_TARGET": cfg["dns_target"]}
    for token, replacement in substitutions.items():
        if dns.count(token) != 1:
            raise ConfigError("Unexpected DNS probe template")
        dns = dns.replace(token, replacement)
    payload[Path("testing/gate01-dns-probe.yaml")] = dns
    output.mkdir(parents=True, exist_ok=False)
    for rel, data in payload.items():
        destination = output / rel
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(data, encoding="utf-8")
    return len(payload)


def main(argv=None):
    root = Path(__file__).resolve().parents[2]
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, default=root/"requirements/lab-config.local.yaml")
    p.add_argument("--output", type=Path, default=root/"build/gate01")
    a = p.parse_args(argv)
    try:
        count = render(root, a.config, a.output)
    except (OSError, ValueError, ConfigError):
        print("Rendering failed: check reviewed local config and choose a new output directory; no cluster changes made.", file=sys.stderr)
        return 2
    print(f"Rendered {count} manifests in {a.output}; review files before any kubectl create.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
