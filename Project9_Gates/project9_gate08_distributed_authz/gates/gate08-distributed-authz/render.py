#!/usr/bin/env python3
"""Compile approved policy, render a new immutable release and locked PEP upgrade."""
from common8 import *
import subprocess,tempfile,uuid,copy
def policy_suite(a,c4,raw):
    docs=sources6(); fixtures=json.loads(MATRIX6.read_text())
    data=dict(fixtures,gate06_test_expected=fixtures["gate06_expected"],gate06_base_iam=docs["baseline"],
              gate06_revoked_iam=docs["revoked"],gate06_restored_iam=docs["restored"])
    def command(args):
        p=subprocess.run([a.opa_cli,*map(str,args)],capture_output=True,text=True,timeout=60)
        if p.returncode: raise g1.CheckError("OPA compile/test failed; inspect locally")
        return p.stdout
    if not re.search(r"^Version:\s*"+re.escape(c4["opa_version"])+r"\s*$",command(["version"]),re.M):raise g1.CheckError("OPA version mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)/"release"; d.mkdir()
        for n,v in raw.items():(d/n).write_text(v)
        f=Path(tmp)/"fixture.json"; f.write_text(canonical(data))
        command(["check","--strict",d])
        command(["test","--fail-on-empty",d,TEST6,ROOT/"tests/policy/gate04_api_test.rego",*TESTS8,f])

def objects8(lab,p2,c4,c7,c8,old,rel,raw,runs):
    oldg7=g7.r7.objects7(lab,p2,c7,old,str(uuid.uuid4()))
    pep=copy.deepcopy(oldg7["pep-deployment.yaml"])
    spec=pep["spec"]["template"]["spec"]
    spec["securityContext"]["fsGroup"]=65532
    spec["volumes"]=[{"name":"decision","secret":{"secretName":SECRET,"defaultMode":288}}]
    domain=lab["dns_target"].rstrip(".").removeprefix("kubernetes.default.svc.")
    env=[{"name":"EXPECTED_POLICY_REVISION","value":rel["revision"]},{"name":"CLUSTER_DOMAIN","value":domain},{"name":"OPA_CA_SHA256","value":c4["ca_sha256"]}]
    mount=[{"name":"decision","mountPath":"/run/pep-decision","readOnly":True}]
    spec["containers"][0].update(image=c8["runtime_image"],env=env,volumeMounts=mount)
    pep["spec"]["template"]["metadata"]["annotations"]={"daneel.lab/expected-policy-revision":rel["revision"],"daneel.lab/source-sha256":c8["source_sha256"]}
    objects=g4.renderer.runtime_objects(lab,c4,rel,raw)
    out={"opa-config.yaml":objects["opa-config.yaml"],"opa-deployment.yaml":objects["opa-deployment.yaml"],"pep-deployment.yaml":pep}
    out["probe-sa.yaml"]=g7.r7.sa7(lab,PROBE_NAME,PEP_NS,"gate08-probe")
    for mode,run in runs.items():
        name=PROBE_NAME+"-"+mode
        c={"name":"probe","image":c8["probe_image"],"imagePullPolicy":"IfNotPresent",
           "env":[*env,{"name":"PROBE_MODE","value":mode},{"name":"PROBE_RUN_ID","value":run}],
           "resources":{"requests":{"cpu":"50m","memory":"128Mi"},"limits":{"cpu":"300m","memory":"256Mi"}},
           "securityContext":g7.r7.container_security(),"volumeMounts":mount}
        p={"restartPolicy":"Never","activeDeadlineSeconds":180,"serviceAccountName":PROBE_NAME,"automountServiceAccountToken":False,
           "enableServiceLinks":False,"securityContext":{**g7.r7.pod_security(),"fsGroup":65532},"containers":[c],"volumes":copy.deepcopy(spec["volumes"])}
        out[mode+".yaml"]={"apiVersion":"v1","kind":"Pod","metadata":g7.r7.metadata7(lab,name,PEP_NS,"gate08-probe"),"spec":p}
    return out

def plan8(lab,c8,rel,runs):
    return {"lab_config_sha256":config_hash(lab),"gate08_config_sha256":config_hash(c8),"gate07_run_id":c8["gate07_run_id"],
            "source_sha256":source8(),"revision":rel["revision"],"runs":runs}
def load_plan(a,lab,c8,rel):
    p=json.loads((a.output/"plan.json").read_text())
    runs=p.get("runs",{})
    if set(runs)!={"baseline","outage","recovery"} or len(set(runs.values()))!=3 or not all(probe.canonical_uuid(x) for x in runs.values()) or p!=plan8(lab,c8,rel,runs):raise g1.CheckError("Stale plan")
    return runs

def main():
    p=argparse.ArgumentParser(description=__doc__); args8(p); a=p.parse_args()
    try:
        lab,p2,p3,c4,c5,c6,c7,c8=configs8(a)
        old,raw,_,_,_=prior8(a,lab,p2,p3,c4,c5,c6,c7,c8)
        rel,new=release8(old,raw); policy_suite(a,c4,new)
        runs={m:str(uuid.uuid4()) for m in ("baseline","outage","recovery")}
        a.output.mkdir(parents=True,exist_ok=False)
        for name,obj in objects8(lab,p2,c4,c7,c8,old,rel,new,runs).items():(a.output/name).write_text(json.dumps(obj,indent=2)+"\n")
        (a.output/"plan.json").write_text(json.dumps(plan8(lab,c8,rel,runs),indent=2)+"\n")
        print("Compiled and rendered Gate 08 revision",rel["revision"])
    except (OSError,ValueError,TypeError,KeyError,g1.CheckError,g1.ConfigError,subprocess.TimeoutExpired):
        print("Render stopped; review source, approval, OPA and destination locally.",file=sys.stderr);return 2
    return 0
if __name__=="__main__":sys.exit(main())
