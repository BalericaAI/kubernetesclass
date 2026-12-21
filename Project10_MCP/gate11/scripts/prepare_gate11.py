#!/usr/bin/env python3
import argparse,secrets,sys
from pathlib import Path
HERE=Path(__file__).resolve().parents[1];sys.path.insert(0,str(HERE/"src"))
from p10_intel.contracts import RunSpec,ProviderConfig
from p10_intel.evidence import synthetic,require
from p10_intel.deployment import lineage,config_for,preflight,make_manifest,output_manifests,LABELS
def main():
    p=argparse.ArgumentParser();p.add_argument("--phase",choices=("mock","live"),required=True);p.add_argument("--spec",required=True)
    p.add_argument("--project-dir",default=str(HERE.parent));p.add_argument("--image");p.add_argument("--storage-class");p.add_argument("--output")
    a=p.parse_args();dest=Path(a.spec);require(not dest.exists(),"Fresh config path required")
    rid=secrets.token_hex(6)
    if a.phase=="mock":
        spec=RunSpec(run_id=rid,evidence=synthetic(),provider=ProviderConfig(provider="mock",cloud="local",model_id="fixture"))
    else:
        require(a.image and a.storage_class and a.output,"Image digest, storage class, output required")
        g1,records,e=lineage(a.project_dir)
        spec=RunSpec(run_id=rid,evidence=e,provider=config_for(g1))
        fs=preflight(g1,records[9][1]["facts"],{**LABELS,"p10-g11-run":rid})
        grp=make_manifest(g1,spec,a.image,a.storage_class,fs["autopilot"]);output_manifests(grp,a.output)
    dest.parent.mkdir(parents=True,exist_ok=True)
    with dest.open("x") as f:f.write(spec.model_dump_json(indent=2)+"\n")
    print("Prepared",a.phase,"run",rid)
    return 0
if __name__=="__main__":raise SystemExit(main())
