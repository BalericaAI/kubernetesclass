"""Private Keycloak and OAuth-aware MCP over the existing dual mTLS path."""
import sys,json,hashlib,copy
from pathlib import Path
HERE=Path(__file__).resolve().parents[1];BASE=HERE.parent
sys.path[:0]=[str(BASE/"gate05/scripts"),str(BASE/"gate04/scripts")]
import gate05_common as prev
from upstream_contracts import *
from gate04_common import volume,mount,pod,peer,np,port,dns,safe_pod,subset,render,digest
from oauth_contracts import Settings as OauthSettings,Directory,KC_HOST,KC_URL,KC_VERSION,ISSUER
IDNS="p10-identity";IDP={"project":"project10","managed-by":"gate06","p10-gate06-role":"issuer"}
SECRETS={k:(ns,n.replace("gate05","gate06")) for k,(ns,n) in prev.SECRETS.items() if k!="other-peer"}
SECRETS["keycloak"]=(IDNS,"p10-gate06-keycloak-tls")
def add_args(p):
    for n in ("gate01","gate02","gate03","gate04","gate05"):
        p.add_argument("--"+n+"-config",required=True);p.add_argument("--"+n+"-report",required=True)
    for n in ("config","public","leaves","directory"):p.add_argument("--"+n,required=True)
def meta(n,ns):return {"name":n,"namespace":ns,"labels":{"project":"project10","managed-by":"gate06"}}
def cm(n,ns,data):return {"apiVersion":"v1","kind":"ConfigMap","metadata":meta(n,ns),"data":data}
def labels(cfg):return {"project":"project10","managed-by":"gate06","p10-gate06-role":"probe","p10-gate06-run":cfg.run_id}
def policies(cfg,g1):
    test=labels(cfg)
    def p(n,ns,select,direction,rules):
        x=np(n,ns,select,direction,rules);x["metadata"]=meta(n,ns);return x
    return [
      p("gate06-issuer-ingress",IDNS,IDP,"ingress",[{"from":[peer(MCP_NS,prev.MCP)],"ports":port(8443)}]),
      p("gate06-mcp-issuer-egress",MCP_NS,prev.MCP,"egress",[{"to":[peer(IDNS,IDP)],"ports":port(8443)}]),
      p("gate06-issuer-probe-ingress",IDNS,IDP,"ingress",[{"from":[peer(TEST_NS,test)],"ports":port(8443)}]),
      p("gate06-gateway-probe-ingress",GW_NS,prev.GW,"ingress",[{"from":[peer(TEST_NS,test)],"ports":port(8443)}]),
      p("gate06-probe-egress",TEST_NS,test,"egress",[dns(g1),{"to":[peer(GW_NS,prev.GW),peer(IDNS,IDP)],"ports":port(8443)}])]
def guard(a,checks,live=False):
    for n in ("gate03","gate02"):sys.path.insert(0,str(BASE/n/"scripts"))
    from gate02_common import gate01_guard,load_settings,groups
    from gate03_common import previous_report
    from pki_contracts import Settings as Gate03Settings
    from validate_gate03 import cluster_checks
    from validate_gate01 import baseline,kget,report_check,ok,cmd_json
    g1,_,h1,facts=gate01_guard(BASE/"gate01",a.gate01_config,a.gate01_report,checks)
    require(ok(checks),"Gate01 guard")
    h2,r2=previous_report(a.gate02_report,"02",a.gate02_config);h3,r3=previous_report(a.gate03_report,"03",a.gate03_config)
    h4,r4=previous_report(a.gate04_report,"04",a.gate04_config);h5,r5=previous_report(a.gate05_report,"05",a.gate05_config)
    require(r2["gate01_evidence_sha256"]==h1 and r3["gate02_evidence_sha256"]==h2 and r3["facts"]["gate01_evidence_sha256"]==h1
      and r4["gate03_evidence_sha256"]==h3 and r5["gate04_evidence_sha256"]==h4,"Prior evidence mismatch")
    g2,_=load_settings(a.gate02_config,g1);g3=Gate03Settings.model_validate_json(Path(a.gate03_config).read_bytes())
    g4=Settings.model_validate_json(Path(a.gate04_config).read_bytes());g5=Gate05Settings.model_validate_json(Path(a.gate05_config).read_bytes())
    cfg=OauthSettings.model_validate_json(Path(a.config).read_bytes())
    prefix=f"{g1.artifact_location}-docker.pkg.dev/{g1.project}/{g1.artifact_repository}/"
    require(all(x.startswith(prefix) for x in (g2.image,g3.image,g4.image,cfg.keycloak_image)),"Approved registry only")
    keep={"gate02-mcp-egress","gate02-falcon-ingress","gate02-lindworm-ingress"}
    old=groups(g2,g1)
    expected=[x for x in old["00-policies.json"] if x["metadata"]["name"] in keep]+prev.policies(g5,g1)[:2]
    if live:expected+=policies(cfg,g1)
    baseline(g1,checks,{"00-setup.json":expected},live=True)
    for item in old["01-backends.json"]:
        n=item["metadata"]["name"];ns=item["metadata"]["namespace"]
        def check(item=item,n=n,ns=ns):
            cur=kget(g1,item["kind"].lower(),n,ns)
            if item["kind"]=="Service":return subset(item["spec"],cur["spec"]),"Private backend"
            return safe_pod(item["spec"]["template"]["spec"],cur["spec"]["template"]["spec"]) and cur["status"].get("readyReplicas")==1,"Unchanged backend"
        report_check(checks,"prior-"+item["kind"]+"-"+n,check)
    if not live:
        for ns,n,image,service_port in [(GW_NS,"mcp-gateway",g4.image,443),(MCP_NS,"mcp-server",g2.image,8443)]:
            report_check(checks,"prior-"+n,lambda ns=ns,n=n,image=image,service_port=service_port:(
                kget(g1,"deployment",n,ns)["spec"]["template"]["spec"]["containers"][0]["image"]==image and
                kget(g1,"deployment",n,ns)["status"].get("readyReplicas")==1 and
                kget(g1,"service",n,ns)["spec"]["ports"]==[{"name":"https","port":service_port,"protocol":"TCP","targetPort":8443}],
                "Prior pinned mTLS workload and service"))
    if ok(checks):
        cluster_checks(g1,g3,checks)
        report_check(checks,"issuer-image",lambda:(bool(cmd_json(["gcloud","artifacts","docker","images","describe",cfg.keycloak_image,"--project",g1.project,"--format=json"])),"Reviewed registry digest exists"))
    certs=load_inputs(a.public,a.leaves,r3,min_remaining=0 if live else 900)
    leaf=loadcrt(Path(a.leaves)/"keycloak.crt");leaf_check(leaf,loadkey(Path(a.leaves)/"keycloak.key"),certs["infra_ca"],KC_HOST,ExtendedKeyUsageOID.SERVER_AUTH,min_remaining=0 if live else 900)
    validate_chain(Path(a.leaves)/"keycloak-chain.crt",leaf,certs["infra_ca"])
    require(spki(leaf.public_key()) not in {spki(v.public_key()) for v in certs.values()},"Issuer key reused")
    certs["keycloak"]=leaf
    directory=Directory.model_validate_json(Path(a.directory).read_bytes()).checked()
    checks.append({"check":"evidence-pki-directory","status":"PASS","detail":"Prior live chain, fresh distinct verified certs and strict enrollment mapping"})
    return g1,g2,g4,cfg,certs,directory,{"gate05_evidence_sha256":h5,"gate04_evidence_sha256":h4,**facts}
def source(n):return (HERE/"scripts"/n).read_text()
def objects(cfg,g1,g2,g4,certs,directory):
    # Adapt prior exact transport manifests, keeping immutable selectors and separate credential mounts.
    old=prev.objects(Gate05Settings(run_id=cfg.run_id),g1,g2,g4,certs)
    def rename(o):return json.loads(json.dumps(o).replace("p10-gate05-","p10-gate06-").replace("project10/gate05-config-sha256","project10/gate06-config-sha256"))
    configs=[rename(x) for x in old["00-config.json"][:4]]
    nginx=configs[0]["data"]["nginx.conf"]
    # Only explicitly named Authorization is passed, after Gate05's TLS and identity checks.
    nginx=nginx.replace("proxy_set_header Content-Type $http_content_type;","proxy_set_header Content-Type $http_content_type;\n            proxy_set_header Authorization $http_authorization;")
    configs[0]["data"]["nginx.conf"]=nginx
    configs[2]["data"].update({"oauth_mcp.py":source("oauth_mcp.py"),"oauth_contracts.py":source("oauth_contracts.py")})
    configs[2]["data"].pop("trusted_mcp.py",None)
    configs[3]["data"]["directory.json"]=directory.model_dump_json()
    # Secret contents are created separately from protected local files.
    configs.append(cm("p10-gate06-probe",TEST_NS,{"oauth_probe.py":source("oauth_probe.py"),"oauth_contracts.py":source("oauth_contracts.py"),
        "gateway_contracts.py":(BASE/"gate04/scripts/gateway_contracts.py").read_text(), "upstream_contracts.py":(BASE/"gate05/scripts/upstream_contracts.py").read_text(),
        "gateway_probe.py":(BASE/"gate04/scripts/gateway_probe.py").read_text()}))
    configs.append(cm("p10-gate06-probe-public",TEST_NS,{**public_data(certs),"directory.json":directory.model_dump_json()}))
    mcp=[rename(x) for x in old["02-mcp.json"]];gateway=[rename(x) for x in old["03-gateway.json"]]
    mcp[0]["spec"]["template"]["spec"]["containers"][0]["args"]=["/code/oauth_mcp.py"]
    hash_=hashlib.sha256(json.dumps(configs,sort_keys=True).encode()).hexdigest()
    for x in (mcp[0],gateway[0]):x["spec"]["template"]["metadata"]["annotations"]={"project10/gate06-config-sha256":hash_}
    for x in configs+mcp+gateway:x["metadata"]["labels"]={"project":"project10","managed-by":"gate06"}
    # Keycloak official image, single disposable non-root dev-file lab. Writable root is a documented exception.
    vols=[volume("tls","secret",SECRETS["keycloak"][1]),volume("realm","secret","p10-gate06-realm"),
          {"name":"data","emptyDir":{"sizeLimit":"1Gi"}},{"name":"tmp","emptyDir":{"sizeLimit":"128Mi"}}]
    kc={"name":"keycloak","image":cfg.keycloak_image,"imagePullPolicy":"IfNotPresent","command":["/opt/keycloak/bin/kc.sh"],
        "args":["start-dev","--http-enabled=false","--https-port=8443","--https-protocols=TLSv1.3",
                "--https-certificate-file=/tls/tls.crt","--https-certificate-key-file=/tls/tls.key","--hostname="+KC_URL,
                "--hostname-strict=true","--cache=local","--import-realm"],
        "env":[{"name":"JAVA_OPTS_APPEND","value":"-Xms128m -Xmx512m -XX:MaxMetaspaceSize=256m"}],
        "securityContext":{"runAsNonRoot":True,"runAsUser":1000,"runAsGroup":1000,"allowPrivilegeEscalation":False,
                           "readOnlyRootFilesystem":False,"capabilities":{"drop":["ALL"]}},
        "resources":{"requests":{"cpu":"250m","memory":"512Mi"},"limits":{"cpu":"1","memory":"1536Mi"}},
        "ports":[{"name":"https","containerPort":8443}],"startupProbe":{"tcpSocket":{"port":8443},"periodSeconds":3,"failureThreshold":100},
        "readinessProbe":{"tcpSocket":{"port":8443},"periodSeconds":3},
        "volumeMounts":[mount("tls","/tls"),mount("realm","/opt/keycloak/data/import"),{"name":"data","mountPath":"/opt/keycloak/data"},{"name":"tmp","mountPath":"/tmp"}]}
    ipod={"serviceAccountName":"identity-sa","automountServiceAccountToken":False,"enableServiceLinks":False,"restartPolicy":"Always",
        "securityContext":{"seccompProfile":{"type":"RuntimeDefault"},"fsGroup":1000},"containers":[kc],"volumes":vols}
    idp={"apiVersion":"apps/v1","kind":"Deployment","metadata":meta("keycloak",IDNS),"spec":{"replicas":1,"strategy":{"type":"Recreate"},
        "selector":{"matchLabels":IDP},"template":{"metadata":{"labels":IDP},"spec":ipod}}}
    ids=prev.service("keycloak",IDNS,IDP,8443);ids["metadata"]=meta("keycloak",IDNS)
    def job(mode):
        vs=[volume("probe","configMap","p10-gate06-probe"),volume("public","configMap","p10-gate06-probe-public"),
            volume("client","secret",SECRETS["client"][1]),volume("credentials","secret","p10-gate06-client-credentials")]
        c={"name":"probe","image":g2.image,"command":["python","/probe/oauth_probe.py"],"args":[mode],
           "volumeMounts":[mount("probe","/probe"),mount("public","/public"),mount("client","/client"),mount("credentials","/credentials")]}
        return {"apiVersion":"batch/v1","kind":"Job","metadata":meta("p10-gate06-"+mode+"-"+cfg.run_id,TEST_NS),
            "spec":{"backoffLimit":0,"activeDeadlineSeconds":240,"template":{"metadata":{"labels":labels(cfg)},"spec":pod(c,vs,"network-probe-sa","Never")}}}
    pol=policies(cfg,g1)
    return {"00-config.json":configs,"01-issuer-policies.json":pol[:2],"02-keycloak.json":[idp,ids],"03-mcp.json":mcp,
            "04-gateway.json":gateway,"05-probe-policy.json":pol[2:],"06-exercise.json":[job("exercise")],"07-after.json":[job("after")]}
