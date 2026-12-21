"""Generate an explicitly scoped transition from the Gate04 plaintext upstream."""
import hashlib,json
from upstream_contracts import *
import gate04_common as g4c
from gate04_common import cm,volume,mount,pod,peer,np,port,dns,safe_pod,subset,render,digest
GW=g4c.label("gateway")
MCP={"project":"project10","managed-by":"gate02","p10-gate02-role":"mcp"}
PERMANENT={"gate05-gateway-egress","gate05-mcp-ingress"}
OLD={"gate04-gateway-egress","gate04-mcp-ingress"}
SECRETS={"gateway":(GW_NS,"p10-gate05-edge-server"),"upstream-client":(GW_NS,"p10-gate05-upstream-client"),
         "mcp-server":(MCP_NS,"p10-gate05-mcp-server"),"client":(TEST_NS,"p10-gate05-ai-client"),
         "other-peer":(TEST_NS,"p10-gate05-other-peer")}
def add_args(p):
    for n in ("gate01-config","gate01-report","gate02-config","gate02-report","gate03-config","gate03-report",
              "gate04-config","gate04-report","config","public","leaves"):p.add_argument("--"+n,required=True)
def meta(n,ns):
    return {"name":n,"namespace":ns,"labels":{"project":"project10","managed-by":"gate05"}}
def labels(role,cfg):
    return {"project":"project10","managed-by":"gate05","p10-gate05-role":role,"p10-gate05-run":cfg.run_id}
def policies(cfg,g1):
    client,direct=labels("client",cfg),labels("direct",cfg)
    def policy(n,ns,selector,direction,rules):
        x=np(n,ns,selector,direction,rules);x["metadata"]=meta(n,ns);return x
    return [
      policy("gate05-gateway-egress",GW_NS,GW,"egress",[dns(g1),{"to":[peer(MCP_NS,MCP)],"ports":port(8443)}]),
      policy("gate05-mcp-ingress",MCP_NS,MCP,"ingress",[{"from":[peer(GW_NS,GW)],"ports":port(8443)}]),
      policy("gate05-gateway-test-ingress",GW_NS,GW,"ingress",[{"from":[peer(TEST_NS,client)],"ports":port(8443)}]),
      policy("gate05-client-egress",TEST_NS,client,"egress",[dns(g1),{"to":[peer(GW_NS,GW)],"ports":port(8443)}]),
      policy("gate05-direct-egress",TEST_NS,direct,"egress",[dns(g1),{"to":[peer(MCP_NS,MCP)],"ports":port(8443)}]),
      policy("gate05-direct-mcp-ingress",MCP_NS,MCP,"ingress",[{"from":[peer(TEST_NS,direct)],"ports":port(8443)}])]
def configmap(n,ns,data):
    x=cm(n,ns,data);x["metadata"]=meta(n,ns);return x
def source(n):return (GATE05/"scripts"/n).read_text()
def secret_volume(slug,alias,path):
    return volume(alias,"secret",SECRETS[slug][1]),mount(alias,path)
def deployment(n,ns,selector,c,vols,sa,annotation):
    return {"apiVersion":"apps/v1","kind":"Deployment","metadata":meta(n,ns),
        "spec":{"replicas":1,"strategy":{"type":"Recreate"},"selector":{"matchLabels":selector},
        "template":{"metadata":{"labels":selector,"annotations":{"project10/gate05-config-sha256":annotation}},
                    "spec":pod(c,vols,sa,"Always")}}}
def service(n,ns,selector,p):
    return {"apiVersion":"v1","kind":"Service","metadata":meta(n,ns),"spec":{"type":"ClusterIP","selector":selector,
        "ports":[{"name":"https","port":p,"targetPort":8443,"protocol":"TCP"}]}}
def job(cfg,g2,mode):
    direct=mode=="direct"
    volumes=[volume("probe","configMap","p10-gate05-probe"),volume("public","configMap","p10-gate05-probe-public")]
    mounts=[mount("probe","/probe"),mount("public","/public")]
    for s in (("client","other-peer") if direct else ("client",)):
        v,m=secret_volume(s,s,"/"+s);volumes.append(v);mounts.append(m)
    c={"name":"probe","image":g2.image,"command":["python","/probe/upstream_probe.py"],"args":[mode],"volumeMounts":mounts}
    n="p10-gate05-"+mode+"-"+cfg.run_id
    return {"apiVersion":"batch/v1","kind":"Job","metadata":meta(n,TEST_NS),
       "spec":{"backoffLimit":0,"activeDeadlineSeconds":180,"template":{"metadata":{"labels":labels("direct" if direct else "client",cfg)},
                  "spec":pod(c,volumes,"network-probe-sa","Never")}}}
def objects(cfg,g1,g2,g4,certs):
    data=public_data(certs)
    upstream_trust=pem(certs["infra_ca"])+pem(certs["root"])
    edge_trust=pem(certs["client_ca"])+pem(certs["root"])
    nginx=template(certs)
    shared={"gateway_contracts.py":(GATE05.parent/"gate04/scripts/gateway_contracts.py").read_text(),
            "upstream_contracts.py":source("upstream_contracts.py")}
    configs=[configmap("p10-gate05-nginx",GW_NS,{"nginx.conf":nginx}),
        configmap("p10-gate05-gw-trust",GW_NS,{"client-trust.crt":edge_trust.decode(),"upstream-trust.crt":upstream_trust.decode()}),
        configmap("p10-gate05-mcp-code",MCP_NS,{**shared,"trusted_mcp.py":source("trusted_mcp.py")}),
        configmap("p10-gate05-mcp-public",MCP_NS,{**data,"upstream-trust.crt":upstream_trust.decode()}),
        configmap("p10-gate05-probe",TEST_NS,{**shared,"upstream_probe.py":source("upstream_probe.py"),
                 "gateway_probe.py":(GATE05.parent/"gate04/scripts/gateway_probe.py").read_text()}),
        configmap("p10-gate05-probe-public",TEST_NS,data)]
    def container(name,image,command,args,vols,ms):
        return {"name":name,"image":image,"command":command,"args":args,"ports":[{"name":"https","containerPort":8443}],
            "readinessProbe":{"tcpSocket":{"port":8443},"periodSeconds":3},
            "livenessProbe":{"tcpSocket":{"port":8443},"periodSeconds":15},"volumeMounts":ms}
    gv=[volume("config","configMap","p10-gate05-nginx"),volume("trust","configMap","p10-gate05-gw-trust")]
    gm=[mount("config","/etc/p10/config"),mount("trust","/etc/p10/trust")]
    for slug,alias,path in (("gateway","tls","/etc/p10/tls"),("upstream-client","upstream","/etc/p10/upstream")):
        v,m=secret_volume(slug,alias,path);gv.append(v);gm.append(m)
    gc=container("nginx",g4.image,["/usr/sbin/nginx"],["-c","/etc/p10/config/nginx.conf","-g","daemon off;"],gv,gm)
    mv=[volume("code","configMap","p10-gate05-mcp-code"),volume("public","configMap","p10-gate05-mcp-public")]
    mm=[mount("code","/code"),mount("public","/public")]
    v,m=secret_volume("mcp-server","tls","/tls");mv.append(v);mm.append(m)
    mc=container("mcp",g2.image,["python"],["/code/trusted_mcp.py"],mv,mm)
    h=hashlib.sha256(json.dumps([nginx,data,shared,source("trusted_mcp.py")],sort_keys=True).encode()).hexdigest()
    pol=policies(cfg,g1)
    return {"00-config.json":configs,"01-permanent.json":pol[:2],
      "02-mcp.json":[deployment("mcp-server",MCP_NS,MCP,mc,mv,"mcp-server-sa",h),service("mcp-server",MCP_NS,MCP,8443)],
      "03-gateway.json":[deployment("mcp-gateway",GW_NS,GW,gc,gv,"mcp-gateway-sa",h),service("mcp-gateway",GW_NS,GW,443)],
      "04-client-policy.json":pol[2:4],"05-exercise.json":[job(cfg,g2,"exercise")],
      "06-direct-policy.json":pol[4:],"07-direct.json":[job(cfg,g2,"direct")],"08-after.json":[job(cfg,g2,"after")]}
def guard(a,checks,live=False):
    import sys
    for n in ("gate03","gate02"):sys.path.insert(0,str(GATE05.parent/n/"scripts"))
    from gate02_common import gate01_guard,load_settings,groups
    from gate03_common import previous_report
    from pki_contracts import Settings as Gate03Settings
    from validate_gate03 import cluster_checks
    g1,_,h1,facts=gate01_guard(GATE05.parent/"gate01",a.gate01_config,a.gate01_report,checks)
    require(all(c["status"]=="PASS" for c in checks),"Gate01 preflight")
    h2,r2=previous_report(a.gate02_report,"02",a.gate02_config)
    h3,r3=previous_report(a.gate03_report,"03",a.gate03_config)
    h4,r4=previous_report(a.gate04_report,"04",a.gate04_config)
    require(r2["gate01_evidence_sha256"]==h1 and r3["gate02_evidence_sha256"]==h2 and r3["facts"]["gate01_evidence_sha256"]==h1 and r4["gate03_evidence_sha256"]==h3,"Evidence chain mismatch")
    g2,_=load_settings(a.gate02_config,g1)
    g3=Gate03Settings.model_validate_json(Path(a.gate03_config).read_bytes())
    g4=Settings.model_validate_json(Path(a.gate04_config).read_bytes())
    cfg=Gate05Settings.model_validate_json(Path(a.config).read_bytes())
    prefix=f"{g1.artifact_location}-docker.pkg.dev/{g1.project}/{g1.artifact_repository}/"
    require(all(x.image.startswith(prefix) for x in (g2,g3,g4)),"Use approved registry digests")
    old=groups(g2,g1);keep={"gate02-mcp-egress","gate02-falcon-ingress","gate02-lindworm-ingress"}
    expected=[x for x in old["00-policies.json"] if x["metadata"]["name"] in keep]
    expected+=policies(cfg,g1)[:4] if live else [p for p in g4c.policies(g4,g1) if p["metadata"]["name"] in OLD]
    # direct path MUST be closed again before independent acceptance.
    from validate_gate01 import baseline,kget,report_check,ok,cmd_json
    baseline(g1,checks,{"00-setup.json":expected},live=True)
    for item in old["01-backends.json"]+([] if live else old["02-mcp.json"]):
        ns=item["metadata"]["namespace"];n=item["metadata"]["name"]
        def check(item=item,ns=ns,n=n):
            cur=kget(g1,item["kind"].lower(),n,ns)
            if item["kind"]=="Service":return subset(item["spec"],cur["spec"]),"Previous private service"
            return safe_pod(item["spec"]["template"]["spec"],cur["spec"]["template"]["spec"]) and cur["status"].get("readyReplicas")==1,"Previous app ready and pinned"
        report_check(checks,"prior-"+item["kind"]+"-"+n,check)
    if not live:
        report_check(checks,"prior-gateway",lambda:(kget(g1,"deployment","mcp-gateway",GW_NS)["spec"]["template"]["spec"]["containers"][0]["image"]==g4.image and
            kget(g1,"deployment","mcp-gateway",GW_NS)["status"].get("readyReplicas")==1,"Gate04 gateway ready/pinned; expiry expected"))
    if ok(checks):
        cluster_checks(g1,g3,checks)
        for label,image in (("mcp",g2.image),("nginx",g4.image)):
            report_check(checks,"approved-image-"+label,lambda image=image:(bool(cmd_json(["gcloud","artifacts","docker","images","describe",image,
                    "--project",g1.project,"--format=json"])),"Approved registry digest exists; review provenance independently"))
    certs=load_inputs(a.public,a.leaves,r3,min_remaining=0 if live else 720)
    checks.append({"check":"predecessor-evidence-and-leaf-contract","status":"PASS","detail":"All four linked live reports; five distinct P384 leaves, exact CA/SAN/EKU and fresh keys"})
    return g1,g2,g4,cfg,certs,{"gate01_evidence_sha256":h1,"gate02_evidence_sha256":h2,"gate03_evidence_sha256":h3,"gate04_evidence_sha256":h4,**facts}
