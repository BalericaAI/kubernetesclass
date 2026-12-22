#!/usr/bin/env python3
"""Read-only Gate 01 verifier; optionally renders manifests locally after preflight."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
from urllib.parse import urlsplit

from gate01_common import NAMES, NET, OBS, TARGET, LABEL, detect_cloud, manifest_groups, read_config, render

class Unavailable(Exception):
    pass

def run(args, timeout=45):
    try:
        # Resolve via PATH/PATHEXT so Windows finds gcloud.cmd; no-op elsewhere.
        args = [shutil.which(args[0]) or args[0], *args[1:]]
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Unavailable(f"{args[0]}: {type(exc).__name__}") from None

def cmd_json(args):
    result = run(args)
    if result.returncode:
        raise Unavailable(f"{args[0]} command failed (exit {result.returncode}); inspect locally")
    try:
        return json.loads(result.stdout)
    except ValueError:
        raise Unavailable(f"{args[0]} returned invalid JSON") from None

def report_check(checks, name, fn):
    try:
        condition, detail = fn()
        checks.append({"check":name,"status":"PASS" if condition else "FAIL","detail":detail})
    except (Unavailable, KeyError, TypeError, ValueError) as exc:
        checks.append({"check":name,"status":"INCONCLUSIVE","detail":str(exc) if isinstance(exc,Unavailable) else type(exc).__name__})

def ok(checks):
    return bool(checks) and all(c["status"]=="PASS" for c in checks)

def preflight(cfg, checks, facts):
    for tool in ("kubectl","gcloud"):
        report_check(checks, f"tool-{tool}", lambda tool=tool:(bool(shutil.which(tool)), f"{tool} required"))
    if not ok(checks):
        return
    def context_check():
        current = run(["kubectl","config","current-context"])
        return current.returncode==0 and current.stdout.strip()==cfg.context, "Current context matches explicit deployment configuration"
    report_check(checks,"approved-context",context_check)
    if not ok(checks):
        return
    try:
        cluster=cmd_json(["gcloud","container","clusters","describe",cfg.cluster,
                          "--location",cfg.cluster_location,"--project",cfg.project,"--format=json"])
    except Unavailable as exc:
        report_check(checks,"gke-describe",lambda: (_ for _ in ()).throw(exc))
        return
    def endpoint_check():
        kubeconfig=cmd_json(["kubectl","--context",cfg.context,"config","view","--minify","-o","json"])
        local=urlsplit(kubeconfig["clusters"][0]["cluster"]["server"]).hostname
        control=cluster.get("controlPlaneEndpointsConfig",{})
        ip=control.get("ipEndpointsConfig",{})
        old=cluster.get("privateClusterConfig",{})
        endpoints=[cluster.get("endpoint"),ip.get("privateEndpoint"),ip.get("publicEndpoint"),
                   old.get("privateEndpoint"),old.get("publicEndpoint"),control.get("dnsEndpointConfig",{}).get("endpoint")]
        allowed={urlsplit(x if "://" in x else "https://"+x).hostname for x in endpoints if x}
        return bool(local and local in allowed),"Kubeconfig server matches GKE-reported control-plane endpoint"
    report_check(checks,"control-plane-endpoint",endpoint_check)
    if not ok(checks):
        return
    def namespaces_check():
        existing=cmd_json(["kubectl","--context",cfg.context,"get","namespaces","-o","json"])["items"]
        collisions=[n for n in existing if n["metadata"]["name"] in NAMES and
                    n["metadata"].get("labels",{}).get("project")!="project10"]
        return not collisions,"No foreign namespace collision with Project 10 names"
    report_check(checks,"namespace-ownership",namespaces_check)
    facts["autopilot"]=bool(cluster.get("autopilot",{}).get("enabled"))
    facts["dataplane_v2"]=cluster.get("networkConfig",{}).get("datapathProvider")=="ADVANCED_DATAPATH"
    report_check(checks,"gke-running",lambda:(cluster.get("status")=="RUNNING","GKE API reports RUNNING"))
    report_check(checks,"workload-identity-pool",lambda:(
        cluster.get("workloadIdentityConfig",{}).get("workloadPool")==f"{cfg.project}.svc.id.goog",
        "Expected project workload identity pool"))
    report_check(checks,"network-policy-enforcement-configured",lambda:(
        facts["dataplane_v2"] or bool(cluster.get("networkPolicy",{}).get("enabled")),
        "Dataplane V2 or enabled GKE NetworkPolicy; actual enforcement tested in live phase"))
    def nodes_check():
        nodes=cmd_json(["kubectl","--context",cfg.context,"get","nodes","-o","json"])["items"]
        actual=detect_cloud(nodes)
        facts["detected_cloud"]=actual
        eligible=[n for n in nodes if any(x.get("type")=="Ready" and x.get("status")=="True" for x in n.get("status",{}).get("conditions",[]))
                  and not n.get("spec",{}).get("unschedulable",False)
                  and (facts["autopilot"] or n.get("metadata",{}).get("labels",{}).get("iam.gke.io/gke-metadata-server-enabled")=="true")]
        project_match=all(n.get("spec",{}).get("providerID","").startswith(f"gce://{cfg.project}/") for n in nodes)
        return actual=="gcp" and project_match and bool(eligible), "GCE node provider IDs match configured project; ready WIF-capable node present"
    report_check(checks,"cloud-and-ready-nodes",nodes_check)
    def api():
        data=cmd_json(["gcloud","services","list","--enabled","--project",cfg.project,
                       "--filter=config.name=aiplatform.googleapis.com","--format=json"])
        return any(x.get("config",{}).get("name")=="aiplatform.googleapis.com" for x in data),"Vertex AI API enabled"
    report_check(checks,"vertex-api",api)
    def artifact():
        repo=cmd_json(["gcloud","artifacts","repositories","describe",cfg.artifact_repository,
                       "--location",cfg.artifact_location,"--project",cfg.project,"--format=json"])
        return repo.get("format")=="DOCKER","Configured Artifact Registry Docker repository exists"
    report_check(checks,"artifact-registry",artifact)
    def image():
        data=cmd_json(["gcloud","artifacts","docker","images","describe",cfg.probe_image,
                       "--project",cfg.project,"--format=json"])
        return bool(data),"Configured exact digest exists in Artifact Registry; signed provenance not established"
    report_check(checks,"probe-image-digest",image)

def kget(cfg, kind, name=None, ns=None):
    args=["kubectl","--context",cfg.context,"get",kind]
    if name: args.append(name)
    if ns: args+=["-n",ns]
    return cmd_json(args+["-o","json"])

def baseline(cfg, checks, groups, live=False):
    expected_extra={}
    if live:
        for item in groups["00-setup.json"]:
            if item["kind"]=="NetworkPolicy":
                expected_extra.setdefault(item["metadata"]["namespace"],{})[item["metadata"]["name"]]=item["spec"]
    for ns,sa in NAMES.items():
        def verify(ns=ns,sa=sa):
            n=kget(cfg,"namespace",ns)
            labels=n["metadata"].get("labels",{})
            account=kget(cfg,"serviceaccount",sa,ns)
            quota=kget(cfg,"resourcequota","p10-quota",ns)["spec"]["hard"]
            limits=kget(cfg,"limitrange","p10-limits",ns)["spec"]["limits"]
            deny=kget(cfg,"networkpolicy","default-deny",ns)["spec"]
            policies=kget(cfg,"networkpolicy",ns=ns)["items"]
            expected={"default-deny",*expected_extra.get(ns,{}).keys()}
            actual={p["metadata"]["name"] for p in policies}
            extras_ok=all(next((p["spec"] for p in policies if p["metadata"]["name"]==name),None)==spec
                          for name,spec in expected_extra.get(ns,{}).items())
            no_public=all(s.get("spec",{}).get("type","ClusterIP")=="ClusterIP" and not s.get("spec",{}).get("externalIPs")
                          for s in kget(cfg,"service",ns=ns)["items"])
            clean=(n.get("status",{}).get("phase")=="Active" and labels.get("project")=="project10"
                   and all(labels.get(f"pod-security.kubernetes.io/{k}")=="restricted" for k in ("enforce","audit","warn"))
                   and account.get("automountServiceAccountToken") is False
                   and quota.get("services.loadbalancers")=="0" and quota.get("services.nodeports")=="0"
                   and all(quota.get(k)==v for k,v in {
                       "requests.cpu":"2","requests.memory":"4Gi","limits.cpu":"4","limits.memory":"8Gi",
                       "pods":"12","services":"8","secrets":"24","configmaps":"24"}.items())
                   and any(l.get("type")=="Container" and l.get("defaultRequest")=={"cpu":"100m","memory":"128Mi"}
                           and l.get("default")=={"cpu":"500m","memory":"256Mi"} and l.get("max")=={"cpu":"2","memory":"2Gi"}
                           for l in limits) and deny.get("podSelector")=={} and set(deny.get("policyTypes",[]))=={"Ingress","Egress"}
                   and not deny.get("ingress") and not deny.get("egress")
                   and actual==expected and extras_ok and no_public)
            return clean,"Namespace active; restricted PSS, scoped SA, quota/limits, exact staged policy set and internal services"
        report_check(checks,f"namespace-{ns}",verify)
    def rbac(verb,resource,ns=None):
        args=["kubectl","--context",cfg.context,"auth","can-i",verb,resource,
              "--as=system:serviceaccount:p10-observability:vertex-probe-sa"]
        if ns: args+=["-n",ns]
        result=run(args)
        # A deny is conclusive only if the impersonation request ran and returned 'no'.
        answer=result.stdout.strip()
        if answer not in {"yes","no"}:
            raise Unavailable("Impersonation not available; authorized reviewer must run this check")
        return answer=="no", "Probe service account denied sensitive Kubernetes capability"
    for verb,resource,ns in [("get","secrets","p10-pki"),("patch","deployments","p10-mcp"),
                              ("create","pods","p10-observability"),("list","nodes",None)]:
        report_check(checks,f"rbac-deny-{verb}-{resource}",lambda verb=verb,resource=resource,ns=ns:rbac(verb,resource,ns))

def live_checks(cfg,checks,groups):
    jobs={}
    def target():
        dep=kget(cfg,"deployment",TARGET,NET)
        ready=dep.get("status",{}).get("readyReplicas",0)==1
        spec=dep["spec"]["template"]["spec"]
        return ready and spec["containers"][0]["image"]==cfg.probe_image and spec["serviceAccountName"]==NAMES[NET],"Pinned, ready internal target"
    report_check(checks,"network-target-ready",target)
    for items in groups.values():
        for expected in items:
            if expected["kind"]!="Job":continue
            ns=expected["metadata"]["namespace"]; name=expected["metadata"]["name"]
            mode=expected["spec"]["template"]["spec"]["containers"][0]["args"][0]
            def check_job(expected=expected,ns=ns,name=name,mode=mode):
                actual=kget(cfg,"job",name,ns)
                status=actual.get("status",{})
                spec=actual["spec"]["template"]["spec"]
                exp=expected["spec"]["template"]["spec"]
                container=spec["containers"][0]; want=exp["containers"][0]
                if not status.get("completionTime") or status.get("succeeded")!=1:
                    return False,"Job not successfully completed; inspect sanitized logs"
                if (spec.get("serviceAccountName")!=exp["serviceAccountName"] or spec.get("automountServiceAccountToken") is not False
                    or actual["spec"]["template"]["metadata"]["labels"].get(LABEL)!=expected["spec"]["template"]["metadata"]["labels"][LABEL]
                    or any(container.get(k)!=want.get(k) for k in ("image","args","env"))
                    or len(spec["containers"])!=1 or spec.get("initContainers") or container.get("envFrom")):
                    return False,"Live job differs from expected probe identity/image/arguments"
                log=run(["kubectl","--context",cfg.context,"logs",f"job/{name}","-n",ns,"--tail=30"])
                if log.returncode:raise Unavailable("Unable to retrieve job logs")
                records=[]
                for line in log.stdout.splitlines():
                    try: rec=json.loads(line)
                    except ValueError:continue
                    if isinstance(rec,dict) and rec.get("probe")==mode:records.append(rec)
                details={"net-allow":"Target reached","net-egress-deny":"TCP timeout","net-ingress-deny":"TCP timeout","vertex":"Non-empty Gemini response"}
                valid=len(records)==1 and records[0].get("status")=="PASS" and records[0].get("detail")==details[mode]
                jobs[name]=(status.get("startTime"),status["completionTime"])
                return valid,details[mode] if valid else "Expected independent probe record missing or not PASS"
            report_check(checks,name,check_job)
    def sequence():
        p=jobs["p10-gate01-positive"]; a=jobs["p10-gate01-positive-after"]
        negatives=[jobs["p10-gate01-egress-deny"],jobs["p10-gate01-ingress-deny"]]
        return all(p[1]<=x[0] and x[1]<=a[0] for x in negatives),"Successful connectivity brackets two negative network tests"
    report_check(checks,"negative-test-sequencing",sequence)

def write_report(path,phase,config_hash,checks,facts):
    status="FAIL" if any(x["status"]=="FAIL" for x in checks) else "PASS" if ok(checks) else "INCONCLUSIVE"
    payload={"project":"Project10","gate":"01","phase":phase,"timestamp":datetime.now(timezone.utc).isoformat(),
             "status":status,"config_sha256":config_hash,"facts":facts,"checks":checks}
    p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(json.dumps(payload,indent=2)+"\n")
    p.with_suffix(p.suffix+".sha256").write_text(hashlib.sha256(p.read_bytes()).hexdigest()+"  "+p.name+"\n")
    for c in checks:print(f'{c["status"]:12} {c["check"]}: {c["detail"]}')
    print(f"{phase.upper()}: {status} | {p}")
    return 0 if status=="PASS" else 1

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--config",required=True)
    parser.add_argument("--phase",choices=["preflight","baseline","live"],required=True)
    parser.add_argument("--report",required=True)
    parser.add_argument("--render-dir",help="Only with preflight: write generated probe manifests locally")
    a=parser.parse_args()
    checks=[];facts={};config_hash=None
    try:
        cfg,config_hash=read_config(a.config)
    except Exception:
        checks.append({"check":"config","status":"FAIL","detail":"Invalid or missing config; compare example; no values logged"})
        return write_report(a.report,a.phase,config_hash,checks,facts)
    try:
        preflight(cfg,checks,facts)
    except Unavailable as exc:
        checks.append({"check":"preflight","status":"INCONCLUSIVE","detail":str(exc)})
    if ok(checks):
        groups=manifest_groups(cfg,facts["dataplane_v2"],facts["autopilot"])
        if a.phase in ("baseline","live"):baseline(cfg,checks,groups,live=a.phase=="live")
        if a.phase=="live" and ok(checks):live_checks(cfg,checks,groups)
        if a.render_dir and a.phase=="preflight" and ok(checks):render(groups,a.render_dir)
    return write_report(a.report,a.phase,config_hash,checks,facts)

if __name__=="__main__":
    sys.exit(main())
