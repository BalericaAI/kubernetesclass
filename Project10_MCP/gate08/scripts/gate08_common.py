"""Rotate two client identities while preserving Gate07's infrastructure boundary."""
import sys,json,hashlib,copy
from pathlib import Path
HERE=Path(__file__).resolve().parents[1];BASE=HERE.parent
sys.path[:0]=[str(BASE/n) for n in ("gate07/scripts","gate06/scripts","gate05/scripts","gate04/scripts","gate02/src","gate03/scripts")]+[str(HERE/"scripts")]
import gate07_common as g7
import gate06_common as g6
import gate05_common as prev
from upstream_contracts import *
from gate04_common import volume,mount,pod,peer,np,port,dns,safe_pod,subset,render,digest
from oauth_contracts import Settings as OauthSettings,Directory,KC_HOST,KC_VERSION,ISSUER,OTHER
from policy_contracts import OPA_HOST,PDP_CLIENT,OPA_VERSION
from rotation_contracts import BAO_HOST,ACTORS,TTL_SECONDS,ROTATE_SECONDS
from gate03_common import LABELS as BAO_LABELS
from pki_contracts import BOOT_ROOT_CN
IDNS=g7.IDNS;PNS=g7.PNS;IDP=g7.IDP;PKINS="p10-pki"
SECRETS={k:(ns,n.replace("gate07","gate08")) for k,(ns,n) in g7.SECRETS.items() if k not in ("client","other-client")}
class Gate08Settings(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    run_id:str=Field(pattern=r"^[a-f0-9]{10}$")
def add_args(p):
    for n in ("gate01","gate02","gate03","gate04","gate05","gate06","gate07"):
        p.add_argument("--"+n+"-config",required=True);p.add_argument("--"+n+"-report",required=True)
    for n in ("config","public","leaves","directory","listener-cert"):p.add_argument("--"+n,required=True)
def meta(n,ns):return {"name":n,"namespace":ns,"labels":{"project":"project10","managed-by":"gate08"}}
def cm(n,ns,data):return {"apiVersion":"v1","kind":"ConfigMap","metadata":meta(n,ns),"immutable":True,"data":data}
def worker(cfg):return {"project":"project10","managed-by":"gate08","p10-gate08-run":cfg.run_id,"p10-gate08-role":"rotator"}
def policies(cfg,g1):
    w=worker(cfg)
    def p(n,ns,select,direction,rules):
        x=np(n,ns,select,direction,rules);x["metadata"]=meta(n,ns);return x
    return {
      "01-paths.json":[p("gate08-mcp-bao-egress",MCP_NS,prev.MCP,"egress",[{"to":[peer(PKINS,BAO_LABELS)],"ports":port(8200)}]),
        p("gate08-worker-egress",TEST_NS,w,"egress",[dns(g1),{"to":[peer(GW_NS,prev.GW),peer(IDNS,IDP)],"ports":port(8443)},{"to":[peer(PKINS,BAO_LABELS)],"ports":port(8200)}]),
        p("gate08-gateway-worker-ingress",GW_NS,prev.GW,"ingress",[{"from":[peer(TEST_NS,w)],"ports":port(8443)}]),
        p("gate08-issuer-worker-ingress",IDNS,IDP,"ingress",[{"from":[peer(TEST_NS,w)],"ports":port(8443)}])],
      "02-bao-ingress.json":[p("gate08-bao-mcp-ingress",PKINS,BAO_LABELS,"ingress",[{"from":[peer(MCP_NS,prev.MCP)],"ports":port(8200)}]),
        p("gate08-bao-worker-ingress",PKINS,BAO_LABELS,"ingress",[{"from":[peer(TEST_NS,w)],"ports":port(8200)}])]}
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
    h6,r6=previous_report(a.gate06_report,"06",a.gate06_config)
    require(r6["gate05_evidence_sha256"]==h5 and r6["facts"]["directory_sha256"]==digest(a.directory),"Gate06 chain/directory mismatch")
    prior=OauthSettings.model_validate_json(Path(a.gate06_config).read_bytes())
    g7cfg=g7.Gate07Settings.model_validate_json(Path(a.gate07_config).read_bytes())
    h7,r7=previous_report(a.gate07_report,"07",a.gate07_config)
    require(r7["gate06_evidence_sha256"]==h6 and r7["facts"]["directory_sha256"]==digest(a.directory),"Gate07 chain/directory mismatch")
    cfg=Gate08Settings.model_validate_json(Path(a.config).read_bytes())
    prefix=f"{g1.artifact_location}-docker.pkg.dev/{g1.project}/{g1.artifact_repository}/"
    require(all(x.startswith(prefix) for x in (g2.image,g3.image,g4.image,prior.keycloak_image,g7cfg.opa_image)),"Approved registry only")
    keep={"gate02-mcp-egress","gate02-falcon-ingress","gate02-lindworm-ingress"}
    old=groups(g2,g1)
    expected=[x for x in old["00-policies.json"] if x["metadata"]["name"] in keep]+prev.policies(g5,g1)[:2]
    expected+=g6.policies(prior,g1)[:2]
    expected+=g7.policies(g7cfg,g1,prior)[0]
    if live:expected += [x for xs in policies(cfg,g1).values() for x in xs]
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
        report_check(checks,"issuer-image",lambda:(bool(cmd_json(["gcloud","artifacts","docker","images","describe",prior.keycloak_image,"--project",g1.project,"--format=json"])),"Reviewed registry digest exists"))
    if ok(checks):
        expected_data={"authz.rego":(BASE/"gate07/policies/authz.rego").read_text(),"system_authz.rego":(BASE/"gate07/policies/system_authz.rego").read_text(),
            "data.json":json.dumps({"catalog":g7.catalog(Directory.model_validate_json(Path(a.directory).read_bytes()).checked()).model_dump()})}
        report_check(checks,"prior-opa-policy",lambda:(kget(g1,"configmap","p10-gate07-policy",PNS).get("data")==expected_data,"Unchanged Gate07 Rego and grants"))
    certs=load_inputs(a.public,a.leaves,r3,min_remaining=0 if live else 1450)
    leaf=loadcrt(Path(a.leaves)/"keycloak.crt");leaf_check(leaf,loadkey(Path(a.leaves)/"keycloak.key"),certs["infra_ca"],KC_HOST,ExtendedKeyUsageOID.SERVER_AUTH,min_remaining=0 if live else 1450)
    validate_chain(Path(a.leaves)/"keycloak-chain.crt",leaf,certs["infra_ca"])
    require(spki(leaf.public_key()) not in {spki(v.public_key()) for v in certs.values()},"Issuer key reused")
    certs["keycloak"]=leaf
    for slug,cn,ca,eku in (("other-client",OTHER,"client_ca",ExtendedKeyUsageOID.CLIENT_AUTH),
        ("opa",OPA_HOST,"infra_ca",ExtendedKeyUsageOID.SERVER_AUTH),("pdp-client",PDP_CLIENT,"infra_ca",ExtendedKeyUsageOID.CLIENT_AUTH)):
        leaf=loadcrt(Path(a.leaves)/(slug+".crt"))
        leaf_check(leaf,loadkey(Path(a.leaves)/(slug+".key")),certs[ca],cn,eku,min_remaining=0 if live else 1450)
        validate_chain(Path(a.leaves)/(slug+"-chain.crt"),leaf,certs[ca]);certs[slug]=leaf
    require(len({spki(x.public_key()) for x in certs.values()})==len(certs),"Distinct private keys required")
    require(len({(x.issuer.rfc4514_string(),x.serial_number) for x in certs.values()})==len(certs),"Unique issuer/serial required")
    if ok(checks):report_check(checks,"opa-image",lambda:(bool(cmd_json(["gcloud","artifacts","docker","images","describe",g7cfg.opa_image,"--project",g1.project,"--format=json"])),"Reviewed registry digest exists"))
    directory=Directory.model_validate_json(Path(a.directory).read_bytes()).checked()
    require(r7["facts"]["policy_revision"]==g7.catalog(directory).revision,"Gate07 policy revision")
    bootstrap=loadcrt(Path(a.public)/"bootstrap-root.crt");ca_check(bootstrap,BOOT_ROOT_CN,0)
    listener=loadcrt(a.listener_cert);listener.verify_directly_issued_by(bootstrap)
    require(listener.subject==name(BAO_HOST) and listener.not_valid_before_utc<=now()<listener.not_valid_after_utc,"OpenBao TLS listener")
    certs["bootstrap-root"]=bootstrap
    checks.append({"check":"evidence-pki-directory","status":"PASS","detail":"Prior live chain, fresh distinct verified certs and strict enrollment mapping"})
    return g1,g2,g4,cfg,prior,g7cfg,certs,directory,{"gate07_evidence_sha256":h7,"gate06_evidence_sha256":h6,"policy_revision":g7.catalog(directory).revision,**facts}
def source(n):return (HERE/"scripts"/n).read_text()
def rename(obj):
    return json.loads(json.dumps(obj).replace("p10-gate07-","p10-gate08-"))
def objects(cfg,g1,g2,g4,prior,g7cfg,certs,directory):
    old=g7.objects(g7cfg,g1,g2,g4,prior,certs,directory)
    configs=[rename(x) for x in old["00-config.json"][:4]]
    template=configs[0]["data"]["nginx.conf"];start=template.index('    map "$ssl_client_verify');end=template.index("    map $http_x_p10_probe_id",start)
    field='"$ssl_client_verify|$ssl_client_i_dn|$ssl_client_s_dn"'
    lines=['    # Exact issuing CA and enrolled stable subject; MCP checks signed short-lived leaf and CRL.']
    for var,default in (("p10_client_allowed","0"),("p10_client_identity",'""')):
        lines += [f"    map {field} ${var} {{",f"        default {default};"]
        for _,san,_ in ACTORS.values():
            lines.append(f'        "SUCCESS|CN={CLIENT_CA_CN}|CN={san}" '+("1;" if var=="p10_client_allowed" else san+";"))
        lines.append("    }")
    template=template[:start]+"\n".join(lines)+"\n"+template[end:]
    template=template.replace("proxy_set_header X-P10-Client-Cert-SHA256 $p10_client_hash;","proxy_set_header X-P10-Client-Certificate $ssl_client_escaped_cert;")
    template=template.replace("proxy_read_timeout 10s;","proxy_read_timeout 18s;")
    template=template.replace("# Fixed verified issuer/subject/serial from approved public Gate03 leaf.\n    # This serial allowlist is bootstrap-only; Gate08 replaces manual enrollment.","# Stable CA/subject binding; no client-supplied identity fields.")
    configs[0]["data"]["nginx.conf"]=template
    configs[2]["data"].pop("policy_mcp.py")
    configs[2]["data"].update({n:source(n) for n in ("rotation_contracts.py","rotation_mcp.py")})
    for slug in ("client","other-client","other-peer"):
        configs[3]["data"].pop(slug+".crt",None)
    configs[3]["data"]["bootstrap-root.crt"]=pem(certs["bootstrap-root"]).decode()
    for c in configs:c["metadata"]["labels"]=meta(c["metadata"]["name"],c["metadata"]["namespace"])["labels"]
    # Independent private credential mounts; no runtime Kubernetes credential or shared agent secrets.
    worker_code={n:source(n) for n in ("rotation_contracts.py","rotator.py","rotation_probe.py")}
    worker_code.update({n:(BASE/"gate04/scripts"/n).read_text() for n in ("gateway_contracts.py","gateway_probe.py")})
    worker_code["oauth_contracts.py"]=(BASE/"gate06/scripts/oauth_contracts.py").read_text()
    worker_public={k+".crt":pem(certs[k]).decode() for k in ("root","client_ca","bootstrap-root","gateway")}
    worker_public["directory.json"]=directory.model_dump_json()
    configs += [cm("p10-gate08-worker",TEST_NS,worker_code),cm("p10-gate08-worker-public",TEST_NS,worker_public)]
    mcp=[rename(x) for x in old["04-mcp.json"]];gateway=[rename(x) for x in old["05-gateway.json"]]
    mcp[0]["spec"]["template"]["spec"]["containers"][0]["args"]=["/code/rotation_mcp.py"]
    keycloak=copy.deepcopy(old["02-keycloak.json"]);keycloak[0]["spec"]["template"]["spec"]["volumes"][0]["secret"]["secretName"]=SECRETS["keycloak"][1]
    opa=copy.deepcopy(old["03-opa.json"])
    for v in opa[0]["spec"]["template"]["spec"]["volumes"]:
        if v["name"]=="tls":v["secret"]["secretName"]=SECRETS["opa"][1]
    # Keep Gate07's exact OPA policy/selector/trust. Its TLS server leaf alone gets refreshed.
    hash_=hashlib.sha256(json.dumps(configs,sort_keys=True).encode()).hexdigest()
    for obj in (mcp[0],gateway[0],keycloak[0],opa[0]):
        obj["spec"]["template"]["metadata"].setdefault("annotations",{})["project10/gate08-config-sha256"]=hash_
    sas=[{"apiVersion":"v1","kind":"ServiceAccount","metadata":meta("gate08-"+actor+"-sa",TEST_NS),"automountServiceAccountToken":False} for actor in ACTORS]
    def job(actor,mode):
        vols=[volume("code","configMap","p10-gate08-worker"),volume("public","configMap","p10-gate08-worker-public"),
              volume("credentials","secret","p10-gate08-"+actor+"-enrollment"),
              {"name":"rotation","emptyDir":{"medium":"Memory","sizeLimit":"16Mi"}}]
        c={"name":"rotator","image":g2.image,"command":["python","/code/rotation_probe.py"],"args":[actor,mode,cfg.run_id],
           "volumeMounts":[mount("code","/code"),mount("public","/public"),mount("credentials","/credentials"),{"name":"rotation","mountPath":"/rotation"}]}
        return {"apiVersion":"batch/v1","kind":"Job","metadata":meta("p10-gate08-"+actor+"-"+mode+"-"+cfg.run_id,TEST_NS),
                "spec":{"backoffLimit":0,"activeDeadlineSeconds":1320 if mode=="rotate" else 180,
                    "template":{"metadata":{"labels":{**worker(cfg),"p10-gate08-actor":actor}},"spec":pod(c,vols,"gate08-"+actor+"-sa","Never")}}}
    return {"00-config.json":configs+sas,**policies(cfg,g1),"03-keycloak.json":keycloak,"04-opa.json":opa,"05-mcp.json":mcp,
            "06-gateway.json":gateway,"07-rotate.json":[job(a,"rotate") for a in ACTORS],"08-recover.json":[job("falcon","recover")]}
