"""Render Gate 10 policies and temporary unprivileged probes, no cluster writes."""
from common10 import *
def main():
    p=argparse.ArgumentParser(description=__doc__);args10(p);a=p.parse_args()
    try:
        configs=configs10(a);lab,p2=configs[:2];c=configs[-1];_,m=accepted9(a,configs)
        pol=policies(lab,c);pods=probe_objects(lab,p2)
        a.gate10_output.mkdir(parents=True,exist_ok=False)
        for name,objects in (("policies",pol),("probes",pods)):
            d=a.gate10_output/name;d.mkdir()
            for f,o in objects.items():(d/f).write_text(json.dumps(o,indent=2)+"\n")
        (a.gate10_output/"plan.json").write_text(json.dumps(plan10(lab,c,m,pol,pods),indent=2)+"\n")
        print(f"Rendered {len(pol)} policies and {len(pods)} probe objects. Review before applying.")
    except (OSError,ValueError,TypeError,KeyError,g1.ConfigError,g1.CheckError):print("Render stopped; review approved plan and previous evidence.",file=sys.stderr);return 2
    return 0
if __name__=="__main__":sys.exit(main())
