"""Read-only cluster inspection and invocation of fixed, reviewed Gate10/11 validators."""
from .core import *
import subprocess
NAMES=("p10-mcp-gateway","p10-mcp","p10-pki","p10-identity","p10-policy-system","p10-falcon","p10-lindworm","p10-observability","p10-security-testing")
OBS="p10-observability"
def context(root):
    d=read(paths(Path(root),1)[0])
    require(d["cloud"]=="gcp" and d["provider"]=="vertex" and d["fallback_enabled"] is False,"Only approved GKE/Vertex supported")
    for key in ("project","cluster_location","cluster"):
        require(re.fullmatch(r"[a-z][a-z0-9-]+",d[key]),"Invalid GKE context components")
    return "gke_"+d["project"]+"_"+d["cluster_location"]+"_"+d["cluster"]
def command(args,timeout=60):
    try:r=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=False)
    except (FileNotFoundError,subprocess.TimeoutExpired):raise Unknown("Command unavailable or timed out") from None
    if r.returncode:raise Unknown("Cluster/API command unsuccessful")
    return r.stdout
def k(ctx,*args):return parse(command(["kubectl","--context",ctx,*args,"-o","json"]))
def identity(ctx):
    require(command(["kubectl","config","current-context"]).decode().strip()==ctx,"Wrong current kubeconfig context")
    return k(ctx,"get","namespace","kube-system")["metadata"]["uid"]
def snapshot(ctx):
    """No Secret or log reads. The hash covers operational API objects and running pod identity."""
    rows=[]
    for ns in NAMES:
        item=k(ctx,"get","namespace",ns);m=item["metadata"]
        require(m["labels"].get("project")=="project10" and m["labels"].get("pod-security.kubernetes.io/enforce")=="restricted","Namespace drift")
        rows.append([ns,"namespace",m["uid"],m["labels"]])
        deps=k(ctx,"-n",ns,"get","deployments.apps")["items"]
        pods=k(ctx,"-n",ns,"get","pods")["items"]
        selected=set()
        for d in deps:
            m=d["metadata"];s=d["spec"];st=d["status"]
            require(s["replicas"]==st.get("readyReplicas")==st.get("updatedReplicas")==1 and st.get("observedGeneration")==m["generation"],"Operational deployment not ready")
            sel=s["selector"];require(not sel.get("matchExpressions") and sel["matchLabels"],"Unexpected deployment selector")
            ps=[p for p in pods if all(p["metadata"].get("labels",{}).get(k)==v for k,v in sel["matchLabels"].items()) and not p["metadata"].get("deletionTimestamp")]
            require(len(ps)==1,"Deployment pod inventory drift")
            p=ps[0];pm=p["metadata"];selected.add(pm["uid"])
            require(any(c.get("type")=="Ready" and c.get("status")=="True" for c in p["status"].get("conditions",[])),"Operational Pod not Ready")
            require(not p["spec"].get("ephemeralContainers"),"Unexpected ephemeral container")
            cs=p["status"]["containerStatuses"];require(cs and all(c["ready"] for c in cs),"Operational container not ready")
            rows.append([ns,"deployment",m["name"],m["uid"],m["generation"],s,pm["uid"],p["spec"],sorted([c["name"],c["imageID"],c["restartCount"]] for c in cs)])
            for v in p["spec"].get("volumes",[]):
                if "configMap" in v:
                    cm=k(ctx,"-n",ns,"get","configmap",v["configMap"]["name"])
                    rows.append([ns,"mounted-configmap",cm["metadata"]["name"],cm["metadata"]["uid"],digest({"data":cm.get("data",{}),"binaryData":cm.get("binaryData",{})})])
        for kind in ("resourcequota","limitrange"):
            for obj in k(ctx,"-n",ns,"get",kind)["items"]:
                m=obj["metadata"];rows.append([ns,kind,m["name"],m["uid"],obj["spec"]])
        require(all(p["metadata"]["uid"] in selected or p["status"]["phase"]=="Succeeded" for p in pods),"Unexpected active or failed pod")
        for kind in ("services","networkpolicies.networking.k8s.io"):
            for obj in k(ctx,"-n",ns,"get",kind)["items"]:
                m=obj["metadata"];s=obj["spec"]
                if kind=="services":
                    require(s["type"]=="ClusterIP" and not s.get("externalIPs") and not any(p.get("nodePort") for p in s["ports"]),"Public Service or unexpected port")
                rows.append([ns,kind,m["name"],m["uid"],s])
        require(not k(ctx,"-n",ns,"get","ingresses.networking.k8s.io")["items"],"Unexpected Ingress")
    require(sum(r[1]=="deployment" for r in rows)==7,"Expected seven operational deployments")
    return digest(sorted(rows,key=lambda r:tuple(str(x) for x in r[:3])))

def jobs(ctx,names):
    rows=[]
    for name in names:
        j=k(ctx,"-n",OBS,"get","job",name);s=j["status"];m=j["metadata"]
        require(m["name"]==name and s.get("succeeded")==1 and not s.get("failed",0),"Job not successful")
        rows.append({"name":name,"uid":m["uid"],"start":s["startTime"],"end":s["completionTime"]})
    return rows

def stage_names(root,gate,assessment_job="start"):
    cfg=read(paths(Path(root),int(gate))[0]);rid=cfg["run_id"]
    if gate=="10":
        require(re.fullmatch(r"[a-f0-9]{10}",rid),"Invalid Gate10 run ID")
        return [f"p10-gate10-{actor}-{rid}" for actor in ("falcon","lindworm")]
    require(re.fullmatch(r"[a-f0-9]{12}",rid),"Invalid Gate11 run ID")
    return [f"p10-g11-{rid}-{action}" for action in (assessment_job,"acknowledge")]

def run_validator(root,gate,phase,interpreter,report,extra=()):
    root=Path(root)
    script=root/f"gate{gate}"/"scripts"/f"validate_gate{gate}.py"
    # Fixed script/phase; never arbitrary shell or user-supplied command text.
    argv=[str(Path(interpreter).absolute()),str(script),phase,"--report",str(report),*map(str,extra)]
    try:r=subprocess.run(argv,cwd=script.parents[1],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=900)
    except (OSError,subprocess.TimeoutExpired):raise Unknown("Prior validator unavailable/timed out") from None
    h,d=verified(report)
    outcome_checks(d,gate,phase,MARKERS[gate] if phase=="live" else ())
    require(r.returncode==0,"Prior validator exit nonzero")
    return h,d

def gateway_args(root,a):
    return ["--config",paths(root,9)[0],"--gate10-config",paths(root,10)[0],
            "--public",Path(a.public).resolve(),"--leaves",Path(a.leaves).resolve(),
            "--fresh-leaves",Path(a.fresh_leaves).resolve(),"--new-leaves",Path(a.new_leaves).resolve(),
            "--directory",Path(a.directory).resolve()]
def intelligence_args(root,a):
    return ["--spec",paths(root,11)[0],"--project-dir",root,"--image",a.image,"--storage-class",a.storage_class,"--assessment-job",a.assessment_job]
