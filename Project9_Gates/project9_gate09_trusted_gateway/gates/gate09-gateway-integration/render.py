"""Render reviewed manifests after Gate 08; no cluster changes."""
from common9 import *
from certificates import verify
def get_objects(a,configs):
    lab,p2,p3,c4,c5,c6,c7,c8,c9=configs
    old,raw,rel,new,m8,m3,runs=prior9(a,*configs)
    verify(tls_dir(c9),c9["upstream_hostname"],c9)
    objects=objects9(lab,p2,p3,c4,c7,c8,c9,old,rel,new,runs)
    plan={"gate08_run_id":c9["gate08_run_id"],"lab_config_sha256":config_hash(lab),"gate09_config_sha256":config_hash(c9),"source_sha256":source9(),"revision":rel["revision"],"objects":{n:config_hash(o) for n,o in objects.items()}}
    return objects,plan,(old,raw,rel,new,m8,m3,runs)
def main():
    p=argparse.ArgumentParser(description=__doc__);args9(p);a=p.parse_args()
    try:
        objects,plan,_=get_objects(a,configs9(a))
        a.gate09_output.mkdir(parents=True,exist_ok=False)
        for n,x in objects.items():(a.gate09_output/n).write_text(json.dumps(x,indent=2)+"\n")
        (a.gate09_output/"plan.json").write_text(json.dumps(plan,indent=2)+"\n")
        print("Rendered",len(objects),"manifests. Review before applying.")
    except (OSError,TypeError,ValueError,KeyError,g1.CheckError,g1.ConfigError):print("Render stopped; review accepted evidence, config, certificates and output.",file=sys.stderr);return 2
    return 0
if __name__=="__main__":sys.exit(main())
