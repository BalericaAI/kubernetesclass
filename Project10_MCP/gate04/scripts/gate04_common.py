"""Stage private NGINX + scoped network paths over the verified Gate03 baseline."""
import hashlib
import json
from pathlib import Path
import sys
from gateway_contracts import *

LABELS={"project":"project10","managed-by":"gate04"}
ROLE="p10-gate04-role"
RUN="p10-gate04-run"
DEP="mcp-gateway"
GW_CONFIG="p10-gate04-nginx"
GW_TRUST="p10-gate04-client-trust"
PROBE_CONFIG="p10-gate04-probe"
PROBE_TRUST="p10-gate04-public-trust"
PERMANENT={"gate04-mcp-ingress","gate04-gateway-egress"}
TEMP={"gate04-gateway-ingress","gate04-client-egress","gate04-denied-egress"}

def digest(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def add_args(p):
    for n in ("gate01-dir","gate01-config","gate01-report","gate02-dir","gate02-config","gate02-report",
              "gate03-dir","gate03-config","gate03-report","config","public","fresh-dir","expired-dir"):
        p.add_argument("--"+n,required=True)

def label(role,run=None):
    v={**LABELS,ROLE:role}
    if run:v[RUN]=run
    return v
def meta(name,ns,extra=None):
    return {"name":name,"namespace":ns,"labels":{**LABELS,**(extra or {})}}
def peer(ns,labels):
    return {"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":ns}},
            "podSelector":{"matchLabels":labels}}
def np(name,ns,select,direction,rules):
    return {"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":meta(name,ns),
      "spec":{"podSelector":{"matchLabels":select},"policyTypes":[direction.capitalize()],direction:rules}}
def port(n):return [{"protocol":"TCP","port":n}]
def dns(g1):
    if g1.dns.mode=="pod-selector":
        p={"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":g1.dns.namespace}},"podSelector":{"matchLabels":g1.dns.labels}}
    else:p={"ipBlock":{"cidr":g1.dns.cidr}}
    return {"to":[p],"ports":[{"protocol":"UDP","port":53},{"protocol":"TCP","port":53}]}
def policies(cfg,g1):
    gateway=label("gateway");allowed=label("client",cfg.run_id);denied=label("denied",cfg.run_id)
    mcp={"project":"project10","managed-by":"gate02","p10-gate02-role":"mcp"}
    return [
      np("gate04-gateway-ingress",GW_NS,gateway,"ingress",[{"from":[peer(TEST_NS,allowed)],"ports":port(8443)}]),
      np("gate04-gateway-egress",GW_NS,gateway,"egress",[dns(g1),{"to":[peer(MCP_NS,mcp)],"ports":port(8080)}]),
      np("gate04-mcp-ingress",MCP_NS,mcp,"ingress",[{"from":[peer(GW_NS,gateway)],"ports":port(8080)}]),
      np("gate04-client-egress",TEST_NS,allowed,"egress",[dns(g1),{"to":[peer(GW_NS,gateway)],"ports":port(8443)}]),
      np("gate04-denied-egress",TEST_NS,denied,"egress",[dns(g1),{"to":[peer(GW_NS,gateway)],"ports":port(8443)}])
    ]
def guard(a,checks,live=False):
    sys.path.insert(0,str(Path(a.gate03_dir).resolve()/"scripts"))
    sys.path.insert(0,str(Path(a.gate02_dir).resolve()/"scripts"))
    from gate02_common import gate01_guard,load_settings,groups
    from gate03_common import previous_report
    from pki_contracts import Settings as Gate03Settings
    from validate_gate03 import cluster_checks
    g1,hcfg,h1,facts=gate01_guard(a.gate01_dir,a.gate01_config,a.gate01_report,checks)
    require(all(c["status"]=="PASS" for c in checks),"Gate01 preflight failed")
    h2,r2=previous_report(a.gate02_report,"02",a.gate02_config)
    h3,r3=previous_report(a.gate03_report,"03",a.gate03_config)
    require(r2.get("gate01_evidence_sha256")==h1 and r3.get("gate02_evidence_sha256")==h2,"Predecessor report mismatch")
    require(r3.get("facts",{}).get("gate01_evidence_sha256")==h1,"Gate03 predecessor mismatch")
    checks.append({"check":"predecessor-evidence","status":"PASS","detail":"Gate01/02/03 prior live evidence and hashes link correctly"})
    g2,_=load_settings(a.gate02_config,g1)
    g3=Gate03Settings.model_validate_json(Path(a.gate03_config).read_bytes())
    cfg=Settings.model_validate_json(Path(a.config).read_bytes())
    prefix=f"{g1.artifact_location}-docker.pkg.dev/{g1.project}/{g1.artifact_repository}/"
    require(cfg.image.startswith(prefix),"Use approved Gate01 registry digest")
    keep={"gate02-mcp-egress","gate02-falcon-ingress","gate02-lindworm-ingress"}
    old=groups(g2,g1)
    expected=[x for x in old["00-policies.json"] if x["metadata"]["name"] in keep]
    if live:expected+=policies(cfg,g1)
    from validate_gate01 import baseline,ok,report_check,kget,cmd_json
    baseline(g1,checks,{"00-setup.json":expected},live=True)
    if ok(checks):
        for group in ("01-backends.json","02-mcp.json"):
            for item in old[group]:
                ns=item["metadata"]["namespace"];n=item["metadata"]["name"]
                if item["kind"]=="Deployment":
                    def check(ns=ns,n=n,item=item):
                        obj=kget(g1,"deployment",n,ns);status=obj.get("status",{})
                        return (status.get("readyReplicas")==1 and status.get("updatedReplicas")==1 and
                          safe_pod(item["spec"]["template"]["spec"],obj["spec"]["template"]["spec"]),"Gate02 deployment still ready/pinned/hardened")
                    report_check(checks,"prior-"+n,check)
                else:
                    report_check(checks,"prior-service-"+n,lambda ns=ns,n=n,item=item:
                        (subset(item["spec"],kget(g1,"service",n,ns)["spec"]),"Gate02 Service selector and private port retained"))
        cluster_checks(g1,g3,checks)
        report_check(checks,"nginx-image-digest",lambda:(bool(cmd_json(["gcloud","artifacts","docker","images","describe",cfg.image,
                       "--project",g1.project,"--format=json"])),"Exact approved registry digest exists; provenance reviewed separately"))
    certs=inputs(a.public,a.fresh_dir,a.expired_dir,r3,min_remaining=0 if live else 720)
    checks.append({"check":"gate03-leaf-profiles","status":"PASS","detail":"CA fingerprints, trusted distinct fresh keys, actual expired same-issuer fixture, leaf chain/SAN/EKU verified"})
    return g1,g2,cfg,certs,{"gate01_evidence_sha256":h1,"gate02_evidence_sha256":h2,"gate03_evidence_sha256":h3,**facts}

def cm(name,ns,data):return {"apiVersion":"v1","kind":"ConfigMap","metadata":meta(name,ns),"data":data}
def volume(name,kind,ref):
    v={"name":name,kind:{"name" if kind=="configMap" else "secretName":ref}}
    if kind=="secret":v[kind]["defaultMode"]=288
    return v
def mount(name,path):return {"name":name,"mountPath":path,"readOnly":True}
def pod(container,vols,sa,restart,with_tmp=True):
    container.update({"imagePullPolicy":"IfNotPresent","resources":{"requests":{"cpu":"100m","memory":"128Mi"},"limits":{"cpu":"500m","memory":"256Mi"}},
        "securityContext":{"runAsNonRoot":True,"runAsUser":10001,"runAsGroup":10001,
                           "allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True,"capabilities":{"drop":["ALL"]}}})
    if with_tmp:
        vols.append({"name":"tmp","emptyDir":{"sizeLimit":"32Mi"}})
        container["volumeMounts"].append({"name":"tmp","mountPath":"/tmp"})
    return {"serviceAccountName":sa,"automountServiceAccountToken":False,"enableServiceLinks":False,
        "restartPolicy":restart,"securityContext":{"seccompProfile":{"type":"RuntimeDefault"},"fsGroup":10001},
        "containers":[container],"volumes":vols}

def job(cfg,g2,mode):
    role="denied" if mode=="denied" else "client"
    volumes=[volume("probe","configMap",PROBE_CONFIG)]
    mounts=[mount("probe","/probe")]
    if mode!="denied":
        volumes += [volume("trust","configMap",PROBE_TRUST),volume("client","secret",CLIENT_SECRET),volume("expired","secret",EXPIRED_SECRET)]
        mounts += [mount("trust","/trust"),mount("client","/client"),mount("expired","/expired")]
    c={"name":"probe","image":g2.image,"command":["python","/probe/gateway_probe.py"],"args":[mode],"volumeMounts":mounts}
    return {"apiVersion":"batch/v1","kind":"Job","metadata":meta("p10-gate04-"+mode+"-"+cfg.run_id,TEST_NS,{RUN:cfg.run_id}),
        "spec":{"backoffLimit":0,"activeDeadlineSeconds":180,
                "template":{"metadata":{"labels":label(role,cfg.run_id)},"spec":pod(c,volumes,"network-probe-sa","Never")}}}
def objects(cfg,g1,g2,certs):
    nginx=nginx_config(certs)
    configs=[cm(GW_CONFIG,GW_NS,{"nginx.conf":nginx}),
      cm(GW_TRUST,GW_NS,{"client-trust.crt":(pem(certs["client_ca"])+pem(certs["root"])).decode()}),
      cm(PROBE_CONFIG,TEST_NS,{f:(ROOT/"scripts"/f).read_text() for f in ("gateway_probe.py","gateway_contracts.py")}),
      cm(PROBE_TRUST,TEST_NS,{("pki-client" if k=="client_ca" else "pki-infra" if k=="infra_ca" else k)+".crt":pem(v).decode()
                          for k,v in certs.items()})]
    gw=label("gateway")
    c={"name":"nginx","image":cfg.image,"command":["/usr/sbin/nginx"],"args":["-c","/etc/p10/config/nginx.conf","-g","daemon off;"],
       "ports":[{"name":"https","containerPort":8443}],
       "readinessProbe":{"tcpSocket":{"port":8443},"periodSeconds":3},
       "livenessProbe":{"tcpSocket":{"port":8443},"periodSeconds":15},
       "volumeMounts":[mount("config","/etc/p10/config"),mount("trust","/etc/p10/trust"),mount("tls","/etc/p10/tls")]}
    vol=[volume("config","configMap",GW_CONFIG),volume("trust","configMap",GW_TRUST),volume("tls","secret",GW_SECRET)]
    dep={"apiVersion":"apps/v1","kind":"Deployment","metadata":meta(DEP,GW_NS),
         "spec":{"replicas":1,"strategy":{"type":"Recreate"},"selector":{"matchLabels":gw},
           "template":{"metadata":{"labels":gw,"annotations":{"project10/config-sha256":hashlib.sha256(nginx.encode()).hexdigest(),
               "project10/gateway-cert-sha256":fingerprint(certs["gateway"])}},"spec":pod(c,vol,"mcp-gateway-sa","Always")}}}
    svc={"apiVersion":"v1","kind":"Service","metadata":meta(DEP,GW_NS),"spec":{"type":"ClusterIP","selector":gw,
           "ports":[{"name":"https","port":443,"targetPort":8443,"protocol":"TCP"}]}}
    return {"00-config.json":configs,"01-policies.json":policies(cfg,g1),"02-gateway.json":[dep,svc],
            "03-exercise.json":[job(cfg,g2,"exercise")],"04-denied.json":[job(cfg,g2,"denied")],"05-after.json":[job(cfg,g2,"after")]}

def subset(expected,actual):
    if isinstance(expected,dict):return isinstance(actual,dict) and all(k in actual and subset(v,actual[k]) for k,v in expected.items())
    if isinstance(expected,list):return isinstance(actual,list) and len(expected)==len(actual) and all(subset(x,y) for x,y in zip(expected,actual))
    return expected==actual
def safe_pod(expected,actual):
    if not subset(expected,actual) or actual.get("initContainers") or actual.get("ephemeralContainers") or any(actual.get(k) for k in ("hostNetwork","hostPID","hostIPC")):return False
    c=actual["containers"][0];want=expected["containers"][0]
    return (not c["securityContext"].get("privileged") and not c.get("envFrom") and
            all(c.get(k)==want.get(k) for k in ("env","command","args")))
def render(objects,d):
    path=Path(d);path.mkdir(parents=True,exist_ok=False)
    for f,items in objects.items():(path/f).write_text(json.dumps({"apiVersion":"v1","kind":"List","items":items},indent=2)+"\n")
