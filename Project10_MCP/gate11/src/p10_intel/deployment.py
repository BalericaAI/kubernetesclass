"""Build manifest from the verified Gate01-10 lineage; no network policy edits."""
from pathlib import Path
import sys,json,re
from .contracts import *
from .evidence import checked_report,live_packet,require,read
NS="p10-observability";SA="vertex-probe-sa"
LABELS={"project":"project10","p10-gate09-role":"vertex","managed-by":"gate11"}
def lineage(root):
    root=Path(root);records={}
    for i in range(1,11):
        gate=f"{i:02}";base=root/f"gate{gate}"
        r=base/"evidence/live.json";c=base/"config"/f"gate{gate}.local.json"
        h,report=checked_report(r,gate,c)
        if i>1:require(report[f"gate{i-1:02}_evidence_sha256"]==records[i-1][0],"Predecessor evidence chain mismatch")
        records[i]=(h,report)
    cfg_path=root/"gate01/config/gate01.local.json"
    sys.path.insert(0,str(root/"gate01/scripts"))
    from gate01_common import read_config
    g1,_=read_config(cfg_path)
    e=live_packet(root/"gate10/evidence/live.json",root/"gate10/config/gate10.local.json",
                  root/"gate09/evidence/live.json",root/"gate09/config/gate09.local.json",root/"gate10/config/threats.json")
    require(e.source_sha256==records[10][0],"Gate10 evidence changed")
    return g1,records,e
def config_for(g1):
    return ProviderConfig(provider="vertex",cloud="gcp",model_id=g1.model_id,project=g1.project,location=g1.vertex_location,api_cidr=g1.google_api_cidr)
def verify_image(g1,image):
    prefix=f"{g1.artifact_location}-docker.pkg.dev/{g1.project}/{g1.artifact_repository}/"
    require(image.startswith(prefix) and re.fullmatch(r"[a-z0-9][a-z0-9_./-]*@sha256:[a-f0-9]{64}",image[len(prefix):]),"Approved registry digest required")
def make_manifest(g1,spec,image,storage_class,autopilot):
    verify_image(g1,image);require(spec.provider==config_for(g1),"Provider is not the approved Gate01 setting")
    require(re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,62}",storage_class),"Explicit storage class required")
    n=f"p10-g11-{spec.run_id}"
    def meta(name):return {"name":name,"namespace":NS,"labels":{**LABELS,"p10-g11-run":spec.run_id}}
    cm={"apiVersion":"v1","kind":"ConfigMap","metadata":meta(n+"-input"),"immutable":True,"data":{"run.json":spec.model_dump_json()}}
    pvc={"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":meta(n+"-state"),"spec":{"accessModes":["ReadWriteOnce"],"storageClassName":storage_class,"resources":{"requests":{"storage":"1Gi"}}}}
    def job(action):
        c={"name":"intel","image":image,"imagePullPolicy":"IfNotPresent","command":["python","-m","p10_intel.cli"],
           "args":["--spec","/input/run.json","--state","/state","--action",action],
           "env":[{"name":k,"value":v} for k,v in {"HOME":"/tmp","XDG_DATA_HOME":"/tmp/data","XDG_CACHE_HOME":"/tmp/cache","PYTHONDONTWRITEBYTECODE":"1","CREWAI_DISABLE_TELEMETRY":"true","OTEL_SDK_DISABLED":"true","LANGSMITH_TRACING":"false"}.items()],
           "resources":{"requests":{"cpu":"500m","memory":"1Gi"},"limits":{"cpu":"2","memory":"2Gi"}},
           "securityContext":{"runAsNonRoot":True,"runAsUser":10001,"runAsGroup":10001,"allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True,"capabilities":{"drop":["ALL"]}},
           "volumeMounts":[{"name":"input","mountPath":"/input","readOnly":True},{"name":"state","mountPath":"/state"},{"name":"tmp","mountPath":"/tmp"}]}
        ps={"serviceAccountName":SA,"automountServiceAccountToken":False,"enableServiceLinks":False,"restartPolicy":"Never","securityContext":{"runAsNonRoot":True,"runAsUser":10001,"runAsGroup":10001,"fsGroup":10001,"seccompProfile":{"type":"RuntimeDefault"}},
            "containers":[c],"volumes":[{"name":"input","configMap":{"name":n+"-input"}},{"name":"state","persistentVolumeClaim":{"claimName":n+"-state"}},{"name":"tmp","emptyDir":{"sizeLimit":"256Mi"}}]}
        if not autopilot:ps["nodeSelector"]={"iam.gke.io/gke-metadata-server-enabled":"true"}
        return {"apiVersion":"batch/v1","kind":"Job","metadata":meta(n+"-"+action),"spec":{"backoffLimit":0,"activeDeadlineSeconds":480,"template":{"metadata":{"labels":meta(n)["labels"]},"spec":ps}}}
    return {"00-input.json":[cm,pvc],**{f"0{i}-{a}.json":[job(a)] for i,a in enumerate(("start","acknowledge","reject","resume"),1)}}
def output_manifests(grp,dest):
    p=Path(dest);p.mkdir(parents=True,exist_ok=False)
    for name,items in grp.items():(p/name).write_text(json.dumps({"apiVersion":"v1","kind":"List","items":items},indent=2)+"\n")
def matches(selector,labels):
    if any(labels.get(k)!=v for k,v in selector.get("matchLabels",{}).items()):return False
    for x in selector.get("matchExpressions",[]):
        k,op,vs=x["key"],x["operator"],x.get("values",[])
        if op=="In":ok=k in labels and labels[k] in vs
        elif op=="NotIn":ok=k not in labels or labels[k] not in vs
        elif op=="Exists":ok=k in labels
        elif op=="DoesNotExist":ok=k not in labels
        else:raise ValueError("Unexpected selector")
        if not ok:return False
    return True
def verify_policy(g1,policies,dataplane,labels):
    from gate01_common import dns_rule
    cidr,ports=("169.254.169.254/32",[80,8080]) if dataplane else ("169.254.169.252/32",[987,988])
    want={"podSelector":{"matchLabels":{"project":"project10","p10-gate09-role":"vertex"}},"policyTypes":["Egress"],"egress":[dns_rule(g1),
       {"to":[{"ipBlock":{"cidr":cidr}}],"ports":[{"protocol":"TCP","port":p} for p in ports]},
       {"to":[{"ipBlock":{"cidr":g1.google_api_cidr}}],"ports":[{"protocol":"TCP","port":443}]}]}
    selected={p["metadata"]["name"]:p["spec"] for p in policies if matches(p["spec"]["podSelector"],labels)}
    require(set(selected)=={"default-deny","gate09-vertex-egress"},"Unexpected selecting network policy")
    d=selected["default-deny"];require(d["podSelector"]=={} and set(d["policyTypes"])=={"Ingress","Egress"} and not d.get("ingress") and not d.get("egress"),"Default-deny drift")
    require(selected["gate09-vertex-egress"]==want,"Inference egress drift")
def preflight(g1,prior_facts,labels):
    from validate_gate01 import preflight as old_preflight,kget,ok,cmd_json,run
    checks=[];facts={};old_preflight(g1,checks,facts);require(ok(checks),"Gate01 preflight failed")
    require(facts["autopilot"]==prior_facts["autopilot"] and facts["dataplane_v2"]==prior_facts["dataplane_v2"],"CNI or cluster profile drift")
    ns=kget(g1,"namespace",NS);nl=ns["metadata"]["labels"]
    require(nl.get("project")=="project10" and nl.get("pod-security.kubernetes.io/enforce")=="restricted","Namespace security drift")
    sa=kget(g1,"serviceaccount",SA,NS)
    require(sa.get("automountServiceAccountToken") is False and not sa.get("metadata",{}).get("annotations",{}).get("iam.gke.io/gcp-service-account"),"Inference-only KSA drift")
    verify_policy(g1,kget(g1,"networkpolicy",ns=NS)["items"],facts["dataplane_v2"],labels)
    require(not kget(g1,"service",ns=NS)["items"] and not kget(g1,"ingress",ns=NS)["items"],"Unexpected observability exposure")
    principal=f"system:serviceaccount:{NS}:{SA}"
    for verb,res,n in [("get","secrets","p10-pki"),("list","secrets",NS),("create","pods",NS),("create","pods/exec","p10-mcp"),("patch","deployments","p10-mcp"),("create","networkpolicies",NS),("create","rolebindings",NS),("list","nodes",None)]:
        args=["kubectl","--context",g1.context,"auth","can-i",verb,res,"--as="+principal,
              "--as-group=system:serviceaccounts","--as-group=system:serviceaccounts:"+NS,"--as-group=system:authenticated"]
        args+=["-n",n] if n else []
        require(run(args).stdout.strip()=="no","RBAC denial missing or unknown")
    project=cmd_json(["gcloud","projects","describe",g1.project,"--format=json"])
    role=cmd_json(["gcloud","iam","roles","describe","project10VertexProbe","--project",g1.project,"--format=json"])
    require(set(role.get("includedPermissions",[]))=={"aiplatform.endpoints.predict"} and role.get("stage")!="DISABLED","Inference role drift")
    member=f"principal://iam.googleapis.com/projects/{project['projectNumber']}/locations/global/workloadIdentityPools/{g1.project}.svc.id.goog/subject/ns/{NS}/sa/{SA}"
    pol=cmd_json(["gcloud","projects","get-iam-policy",g1.project,"--format=json"])
    direct=[b for b in pol["bindings"] if member in b.get("members",[])]
    require(len(direct)==1 and direct[0]["role"]==f"projects/{g1.project}/roles/project10VertexProbe" and not direct[0].get("condition"),"Direct project WIF grants drift")
    return facts
