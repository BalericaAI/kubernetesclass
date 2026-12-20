"""Render only reviewed manifests; no cluster mutation."""
from common11 import *
def main():
    p=argparse.ArgumentParser(description=__doc__);args11(p);a=p.parse_args()
    try:
        cfg=configs11(a);lab=cfg[0];c=cfg[-1];v,m=accepted10(a,cfg);config=config_for(a,lab,v,m);objects=objects11(lab,c,config)
        a.gate11_output.mkdir(parents=True,exist_ok=False)
        for n,o in objects.items():(a.gate11_output/n).write_text(json.dumps(o,indent=2)+"\n")
        (a.gate11_output/"plan.json").write_text(json.dumps(plan11(lab,c,m,config,objects),indent=2)+"\n")
        print("Rendered",len(objects),"manifests; prior evidence curated to",len(config.accepted),"observations.")
    except (OSError,ValueError,TypeError,KeyError,g1.CheckError,g1.ConfigError):print("Render stopped; verify prior accepted evidence, reviewed config and source.",file=sys.stderr);return 2
    return 0
if __name__=="__main__":sys.exit(main())
