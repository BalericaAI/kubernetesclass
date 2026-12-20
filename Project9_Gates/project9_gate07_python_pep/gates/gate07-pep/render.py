#!/usr/bin/env python3
"""Render private locked PEP and temporary probe; no network credentials, no cluster writes."""
from __future__ import annotations
import argparse
from uuid import uuid4
from gate07_common import *

def labels7(lab,name,component):
    return {"app.kubernetes.io/part-of":"project9-opa-runtime","app.kubernetes.io/name":name,
            "app.kubernetes.io/component":component,"daneel.lab/id":lab["lab_id"]}
def metadata7(lab,name,ns,component,selector_name=None):
    return {"name":name,"namespace":ns,"labels":labels7(lab,selector_name or name,component)}
def sa7(lab,name,ns,component):
    return {"apiVersion":"v1","kind":"ServiceAccount","metadata":metadata7(lab,name,ns,component),"automountServiceAccountToken":False}
def pod_security():
    return {"runAsNonRoot":True,"runAsUser":65532,"runAsGroup":65532,"seccompProfile":{"type":"RuntimeDefault"}}
def container_security():
    return {"runAsNonRoot":True,"allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True,"capabilities":{"drop":["ALL"]}}
def objects7(lab,p2,c7,release,run):
    ls=labels7(lab,PEP_DEPLOY,"pep")
    annotations={"daneel.lab/expected-policy-revision":release["revision"],"daneel.lab/source-sha256":c7["pep_source_sha256"]}
    c={"name":"pep","image":c7["pep_image"],"imagePullPolicy":"IfNotPresent",
       "env":[{"name":"EXPECTED_POLICY_REVISION","value":release["revision"]}],
       "ports":[{"containerPort":8080,"name":"http","protocol":"TCP"}],"securityContext":container_security(),
       "resources":{"requests":{"cpu":"100m","memory":"128Mi"},"limits":{"cpu":"500m","memory":"256Mi"}},
       "startupProbe":{"httpGet":{"path":"/healthz","port":"http"},"periodSeconds":2,"failureThreshold":30},
       "livenessProbe":{"httpGet":{"path":"/healthz","port":"http"},"periodSeconds":10,"timeoutSeconds":2},
       "readinessProbe":{"httpGet":{"path":"/readyz","port":"http"},"periodSeconds":5,"timeoutSeconds":2}}
    d={"apiVersion":"apps/v1","kind":"Deployment","metadata":metadata7(lab,PEP_DEPLOY,PEP_NS,"pep"),
       "spec":{"replicas":1,"selector":{"matchLabels":ls},"strategy":{"type":"Recreate"},
               "template":{"metadata":{"labels":ls,"annotations":annotations},
                 "spec":{"serviceAccountName":PEP_SA,"automountServiceAccountToken":False,"enableServiceLinks":False,"securityContext":pod_security(),"containers":[c]}}}}
    svc={"apiVersion":"v1","kind":"Service","metadata":metadata7(lab,PEP_SVC,PEP_NS,"pep"),
         "spec":{"type":"ClusterIP","selector":ls,"ports":[{"port":8080,"targetPort":"http","name":"http","protocol":"TCP"}]}}
    domain=lab["dns_target"].rstrip(".").removeprefix("kubernetes.default.svc.")
    pc={"name":"probe","image":p2["kingdoms_image"],"imagePullPolicy":"IfNotPresent","command":["python","-c",PROBE7_SOURCE.read_text()],
        "env":[{"name":"PEP_HOST","value":f"{PEP_SVC}.{PEP_NS}.svc.{domain}"},{"name":"PROBE_RUN_ID","value":run}],
        "resources":{"requests":{"cpu":"50m","memory":"64Mi"},"limits":{"cpu":"200m","memory":"128Mi"}},"securityContext":container_security()}
    pod={"apiVersion":"v1","kind":"Pod","metadata":metadata7(lab,PROBE7,PROBE_NS,"gate07-probe"),
         "spec":{"restartPolicy":"Never","activeDeadlineSeconds":90,"serviceAccountName":PROBE7,"automountServiceAccountToken":False,
                 "enableServiceLinks":False,"securityContext":pod_security(),"containers":[pc]}}
    return {"pep-sa.yaml":sa7(lab,PEP_SA,PEP_NS,"pep"),"pep-deployment.yaml":d,"pep-service.yaml":svc,
            "gate07-probe-sa.yaml":sa7(lab,PROBE7,PROBE_NS,"gate07-probe"),"gate07-probe.yaml":pod}
def make_plan(lab,c7,release,run):
    return {"lab_config_sha256":config_hash(lab),"gate07_config_sha256":config_hash(c7),"gate06_run_id":c7["gate06_run_id"],
            "policy_revision":release["revision"],"probe_run_id":run,"probe_script_sha256":sha(PROBE7_SOURCE.read_bytes()),"source_sha256":source_digest()}
def load_plan(path,lab,c7,release):
    plan=json.loads(path.read_text())
    if not probe.canonical_uuid(plan.get("probe_run_id")) or plan!=make_plan(lab,c7,release,plan["probe_run_id"]):
        raise g1.CheckError("Stale or changed Gate 07 plan")
    return plan
def main():
    p=argparse.ArgumentParser(description=__doc__); args7(p)
    p.add_argument("--output",type=Path,default=ROOT/"build/gate07/manifests"); a=p.parse_args()
    try:
        lab,p2,p3,c4,c5,c6,c7=configs7(a); rel,_,_,_=accepted6(a,lab,p2,p3,c4,c5,c6,c7)
        run=str(uuid4()); objs=objects7(lab,p2,c7,rel,run)
        a.output.mkdir(parents=True,exist_ok=False)
        for name,obj in objs.items(): (a.output/name).write_text(json.dumps(obj,indent=2)+"\n")
        (a.output/"plan.json").write_text(json.dumps(make_plan(lab,c7,rel,run),indent=2)+"\n")
        print("Rendered five non-secret manifests; locked PEP only.")
    except (OSError,ValueError,TypeError,KeyError,g1.ConfigError,g1.CheckError):
        print("Render stopped; review Gate 06 evidence, source/image and fresh output.",file=sys.stderr); return 2
    return 0
if __name__=="__main__": sys.exit(main())
