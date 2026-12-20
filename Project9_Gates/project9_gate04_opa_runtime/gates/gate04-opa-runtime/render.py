#!/usr/bin/env python3
"""Render immutable OPA release and temporary service probe; no cluster changes."""
from __future__ import annotations
import argparse
import json
import sys
from uuid import uuid4
from gate04_common import *
from opa_credentials import read_token
sys.path.insert(0,str(ROOT/"policies/release"))
from release_policy import load_release
sys.path.pop(0)

def pod_security():
    return {"runAsNonRoot":True,"runAsUser":65532,"runAsGroup":65532,"fsGroup":65532,
            "seccompProfile":{"type":"RuntimeDefault"}}
def container_security():
    return {"runAsNonRoot":True,"allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True,
            "capabilities":{"drop":["ALL"]}}
def health():
    return {"httpGet":{"path":"/health","port":"https","scheme":"HTTPS"},
            "periodSeconds":5,"timeoutSeconds":2,"failureThreshold":3}
def service_account(lab,name,ns,component):
    return {"apiVersion":"v1","kind":"ServiceAccount","metadata":meta(lab,name,ns,component),
            "automountServiceAccountToken":False}
def runtime_objects(lab,cfg,release,raw):
    ls=labels(lab)
    rev=release["revision"]
    cmname=release["configmap_name"]
    cm={"apiVersion":"v1","kind":"ConfigMap","metadata":meta(lab,cmname),"immutable":True,"data":raw}
    cm["metadata"]["annotations"]={"daneel.lab/policy-revision":rev}
    c={"name":"opa","image":cfg["opa_image"],"imagePullPolicy":"IfNotPresent",
       "args":["run","--server","--addr=https://0.0.0.0:8181","--authentication=token","--authorization=basic",
               "--tls-cert-file=/tls/tls.crt","--tls-private-key-file=/tls/tls.key","--disable-telemetry",
               "--log-level=error","--log-format=json","/policy"],
       "ports":[{"name":"https","containerPort":PORT,"protocol":"TCP"}],
       "securityContext":container_security(),
       "resources":{"requests":{"cpu":"100m","memory":"128Mi"},"limits":{"cpu":"500m","memory":"256Mi"}},
       "volumeMounts":[{"name":"policy","mountPath":"/policy","readOnly":True},{"name":"tls","mountPath":"/tls","readOnly":True}],
       "startupProbe":dict(health(),failureThreshold=24),"readinessProbe":health(),"livenessProbe":dict(health(),periodSeconds=10)}
    pod={"serviceAccountName":SA,"automountServiceAccountToken":False,"securityContext":pod_security(),
         "containers":[c],"volumes":[{"name":"policy","configMap":{"name":cmname,"defaultMode":292}},
                                     {"name":"tls","secret":{"secretName":TLS_SECRET,"defaultMode":288}}],
         "affinity":{"podAntiAffinity":{"preferredDuringSchedulingIgnoredDuringExecution":[
             {"weight":100,"podAffinityTerm":{"labelSelector":{"matchLabels":ls},"topologyKey":"kubernetes.io/hostname"}}]}}}
    deployment={"apiVersion":"apps/v1","kind":"Deployment","metadata":meta(lab,DEPLOY),
        "spec":{"replicas":REPLICAS,"selector":{"matchLabels":ls},"strategy":{"type":"Recreate"},
                "template":{"metadata":{"labels":ls,"annotations":{"daneel.lab/policy-revision":rev}},"spec":pod}}}
    service={"apiVersion":"v1","kind":"Service","metadata":meta(lab,SERVICE),
             "spec":{"type":"ClusterIP","selector":ls,"ports":[{"name":"https","port":PORT,"targetPort":"https","protocol":"TCP"}]}}
    return {"opa-sa.yaml":service_account(lab,SA,NS,DEPLOY),"opa-config.yaml":cm,
            "opa-deployment.yaml":deployment,"opa-runtime-service.yaml":service}

def probe_objects(lab,p2,release,ca_pem,run_id):
    c={"name":"probe","image":p2["kingdoms_image"],"imagePullPolicy":"IfNotPresent",
       "command":["python","-c",PROBE_SOURCE.read_text(encoding="utf-8")],
       "env":[{"name":"OPA_HOST","value":service_host(lab)},{"name":"CA_PEM","value":ca_pem},
              {"name":"EXPECTED_REVISION","value":release["revision"]},{"name":"PROBE_RUN_ID","value":run_id}],
       "resources":{"requests":{"cpu":"50m","memory":"64Mi"},"limits":{"cpu":"200m","memory":"128Mi"}},
       "securityContext":container_security(),
       "volumeMounts":[{"name":"decision-client","mountPath":"/run/decision-client","readOnly":True}]}
    pod={"apiVersion":"v1","kind":"Pod","metadata":meta(lab,PROBE,PROBE_NS,PROBE),
         "spec":{"restartPolicy":"Never","activeDeadlineSeconds":90,"serviceAccountName":PROBE,
                 "automountServiceAccountToken":False,"securityContext":pod_security(),"containers":[c],
                 "volumes":[{"name":"decision-client","secret":{"secretName":PROBE_TOKEN,"defaultMode":288}}]}}
    return {"gate04-opa-probe-sa.yaml":service_account(lab,PROBE,PROBE_NS,PROBE),"gate04-opa-probe.yaml":pod}

def render(lab,p2,p3,cfg,evidence,token,release_path,output):
    prior(evidence,lab,p2,p3,cfg)
    ca_pem=ca_path(cfg).read_text(encoding="utf-8")
    release,raw=load_release(cfg,token,release_path)
    run_id=str(uuid4())
    objects=runtime_objects(lab,cfg,release,raw)|probe_objects(lab,p2,release,ca_pem,run_id)
    output.mkdir(parents=True,exist_ok=False)
    for name,obj in objects.items(): (output/name).write_text(json.dumps(obj,indent=2)+"\n")
    plan={"probe_run_id":run_id,"lab_config_sha256":config_hash(lab),"gate04_config_sha256":config_hash(cfg),
          "revision":release["revision"],"probe_script_sha256":sha(PROBE_SOURCE.read_bytes())}
    (output/"plan.json").write_text(json.dumps(plan,indent=2)+"\n")
    return plan

def load_plan(path,lab,cfg,release):
    plan=json.loads(path.read_text())
    if (not isinstance(plan,dict) or set(plan)!={"probe_run_id","lab_config_sha256","gate04_config_sha256","revision","probe_script_sha256"}
        or not probe.canonical_uuid(plan["probe_run_id"]) or plan["lab_config_sha256"]!=config_hash(lab)
        or plan["gate04_config_sha256"]!=config_hash(cfg) or plan["revision"]!=release["revision"]
        or plan["probe_script_sha256"]!=sha(PROBE_SOURCE.read_bytes())):
        raise g1.CheckError("Stale or invalid render plan")
    return plan

def main():
    p=argparse.ArgumentParser(description=__doc__); cli_args(p)
    p.add_argument("--release",type=Path,default=ROOT/"build/gate04/release")
    p.add_argument("--output",type=Path,default=ROOT/"build/gate04/manifests")
    a=p.parse_args()
    try: render(*read_cli(a),a.evidence_dir,read_token(a.token),a.release,a.output)
    except (OSError,ValueError,TypeError,g1.CheckError,g1.ConfigError):
        print("Render stopped; verify approved release, evidence, TLS and fresh output directory.",file=sys.stderr); return 2
    print("Rendered six non-secret manifests, including immutable release and fresh probe plan.")
    return 0
if __name__=="__main__": sys.exit(main())
