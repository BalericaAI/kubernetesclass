#!/usr/bin/env python3
"""Render reviewed non-secret Kubernetes YAML (JSON syntax); never write to cluster."""
import argparse
import json
import sys
from gate03_common import *

def render(lab,previous,cfg,evidence,output):
    prerequisite(evidence,lab,previous,cfg)
    ca_path(cfg)
    output.mkdir(parents=True,exist_ok=False)
    for obj in all_objects(lab,previous,cfg):
        (output/object_file(obj)).write_text(json.dumps(obj,indent=2)+"\n")
    print(f"Rendered {len(all_objects(lab,previous,cfg))} non-secret objects in {output}")

def main():
    p=argparse.ArgumentParser(description=__doc__); cli_args(p)
    p.add_argument("--output",type=Path,default=ROOT/"build/gate03/manifests")
    a=p.parse_args()
    try: render(*read_configs(a.lab_config,a.gate02_config,a.config),a.evidence_dir,a.output)
    except (OSError,ValueError,TypeError,g1.CheckError,g1.ConfigError):
        print("INCONCLUSIVE: invalid approved configuration/evidence/CA or output exists",file=sys.stderr); return 2
    return 0
if __name__=="__main__": sys.exit(main())
