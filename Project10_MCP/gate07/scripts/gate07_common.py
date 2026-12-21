"""Gate07 renders a private deterministic PDP and updates the prior PEP."""
import sys,json,hashlib,copy
from pathlib import Path
HERE=Path(__file__).resolve().parents[1];BASE=HERE.parent
sys.path[:0]=[str(BASE/"gate06/scripts"),str(BASE/"gate05/scripts"),str(BASE/"gate04/scripts"),str(BASE/"gate02/src"),str(HERE/"scripts")]
import gate06_common as g6
import gate05_common as prev
from upstream_contracts import *
from gate04_common import volume,mount,pod,peer,np,port,dns,safe_pod,subset,render,digest
from oauth_contracts import Settings as OauthSettings,Directory,KC_HOST,KC_URL,KC_VERSION,ISSUER,OTHER
from policy_contracts import make_catalog,OPA_HOST,PDP_CLIENT,OPA_VERSION
IDNS=g6.IDNS;IDP=g6.IDP;PNS="p10-policy-system"
OPA_LABELS={"project":"project10","p10-gate07-role":"pdp"}
SECRETS={k:(ns,n.replace("gate06","gate07")) for k,(ns,n) in g6.SECRETS.items()}
SECRETS.update({"other-client":(TEST_NS,"p10-gate07-other-client"),"opa":(PNS,"p10-gate07-opa-tls"),"pdp-client":(MCP_NS,"p10-gate07-pdp-client")})
class Gate07Settings(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    run_id:str=Field(pattern=r"^[a-f0-9]{10}$")
    opa_image:str=Field(pattern=r"^[a-z0-9][a-z0-9._:/-]+@sha256:[0-9a-f]{64}$")
def add_args(p):
    for n in ("gate01","gate02","gate03","gate04","gate05","gate06"):
        p.add_argument("--"+n+"-config",required=True);p.add_argument("--"+n+"-report",required=True)
    for n in ("config","public","leaves","directory"):p.add_argument("--"+n,required=True)
def meta(n,ns):return {"name":n,"namespace":ns,"labels":{"project":"project10","managed-by":"gate07"}}
def cm(n,ns,data):return {"apiVersion":"v1","kind":"ConfigMap","metadata":meta(n,ns),"immutable":True,"data":data}
def rename(obj):
    return json.loads(json.dumps(obj).replace("p10-gate06-","p10-gate07-").replace("p10-gate07-realm","p10-gate06-realm"))
def policies(cfg,g1,prior):
    def p(n,ns,select,direction,rules):
        x=np(n,ns,select,direction,rules);x["metadata"]=meta(n,ns);return x
    permanent=[p("gate07-opa-ingress",PNS,OPA_LABELS,"ingress",[{"from":[peer(MCP_NS,prev.MCP)],"ports":port(8443)}]),
               p("gate07-mcp-opa-egress",MCP_NS,prev.MCP,"egress",[{"to":[peer(PNS,OPA_LABELS)],"ports":port(8443)}])]
    # Retain issuer selectors; only change probe identity and rule names.
    probe=copy.deepcopy(g6.policies(OauthSettings(run_id=cfg.run_id,keycloak_image=prior.keycloak_image),g1)[2:])
    for x in probe:
        x["metadata"]=meta(x["metadata"]["name"].replace("gate06","gate07"),x["metadata"]["namespace"])
        def replace_probe(node):
            if isinstance(node,dict):
                if node.get("p10-gate06-role")=="probe":
                    node.pop("p10-gate06-role");node.pop("p10-gate06-run")
                    node.update({"managed-by":"gate07","p10-gate07-role":"probe","p10-gate07-run":cfg.run_id})
                for v in node.values():replace_probe(v)
            elif isinstance(node,list):
                for v in node:replace_probe(v)
        replace_probe(x)
    return permanent,probe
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
    cfg=Gate07Settings.model_validate_json(Path(a.config).read_bytes())
    prefix=f"{g1.artifact_location}-docker.pkg.dev/{g1.project}/{g1.artifact_repository}/"
    require(all(x.startswith(prefix) for x in (g2.image,g3.image,g4.image,prior.keycloak_image,cfg.opa_image)),"Approved registry only")
    keep={"gate02-mcp-egress","gate02-falcon-ingress","gate02-lindworm-ingress"}
    old=groups(g2,g1)
    expected=[x for x in old["00-policies.json"] if x["metadata"]["name"] in keep]+prev.policies(g5,g1)[:2]
    expected+=g6.policies(prior,g1)[:2]
    if live:
        permanent,probe=policies(cfg,g1,prior);expected+=permanent+probe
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
    certs=load_inputs(a.public,a.leaves,r3,min_remaining=0 if live else 900)
    leaf=loadcrt(Path(a.leaves)/"keycloak.crt");leaf_check(leaf,loadkey(Path(a.leaves)/"keycloak.key"),certs["infra_ca"],KC_HOST,ExtendedKeyUsageOID.SERVER_AUTH,min_remaining=0 if live else 900)
    validate_chain(Path(a.leaves)/"keycloak-chain.crt",leaf,certs["infra_ca"])
    require(spki(leaf.public_key()) not in {spki(v.public_key()) for v in certs.values()},"Issuer key reused")
    certs["keycloak"]=leaf
    for slug,cn,ca,eku in (("other-client",OTHER,"client_ca",ExtendedKeyUsageOID.CLIENT_AUTH),
        ("opa",OPA_HOST,"infra_ca",ExtendedKeyUsageOID.SERVER_AUTH),("pdp-client",PDP_CLIENT,"infra_ca",ExtendedKeyUsageOID.CLIENT_AUTH)):
        leaf=loadcrt(Path(a.leaves)/(slug+".crt"))
        leaf_check(leaf,loadkey(Path(a.leaves)/(slug+".key")),certs[ca],cn,eku,min_remaining=0 if live else 900)
        validate_chain(Path(a.leaves)/(slug+"-chain.crt"),leaf,certs[ca]);certs[slug]=leaf
    require(len({spki(x.public_key()) for x in certs.values()})==len(certs),"Distinct private keys required")
    require(len({(x.issuer.rfc4514_string(),x.serial_number) for x in certs.values()})==len(certs),"Unique issuer/serial required")
    if ok(checks):report_check(checks,"opa-image",lambda:(bool(cmd_json(["gcloud","artifacts","docker","images","describe",cfg.opa_image,"--project",g1.project,"--format=json"])),"Reviewed registry digest exists"))
    directory=Directory.model_validate_json(Path(a.directory).read_bytes()).checked()
    checks.append({"check":"evidence-pki-directory","status":"PASS","detail":"Prior live chain, fresh distinct verified certs and strict enrollment mapping"})
    return g1,g2,g4,cfg,prior,certs,directory,{"gate06_evidence_sha256":h6,"gate05_evidence_sha256":h5,**facts}
def source(n):return (HERE/"scripts"/n).read_text()
def catalog(directory):return make_catalog(directory,json.loads((HERE/"policies/grants.json").read_text()))
def objects(cfg,g1,g2,g4,prior,certs,directory):
    current=OauthSettings(run_id=cfg.run_id,keycloak_image=prior.keycloak_image)
    old=g6.objects(current,g1,g2,g4,certs,directory)
    cat=catalog(directory)
    configs=[rename(x) for x in old["00-config.json"]]
    s=configs[0]["data"]["nginx.conf"]
    maps=[];field='"$ssl_client_verify|$ssl_client_i_dn|$ssl_client_s_dn|$ssl_client_serial"'
    pairs=[(CLIENT,certs["client"]),(OTHER,certs["other-client"])]
    for variable,default,getter in (("p10_client_allowed","0",lambda san,c:"1"),("p10_client_identity",'""',lambda san,c:san),
                                  ("p10_client_hash",'""',lambda san,c:fingerprint(c))):
        lines=[f"    map {field} ${variable} {{",f"        default {default};"]
        for san,c in pairs:lines.append(f'        "SUCCESS|CN={CLIENT_CA_CN}|CN={san}|{serial_hex(c)}" {getter(san,c)};')
        maps.append("\n".join(lines+["    }"]))
    start=s.index("    map "+field);end=s.index("    map $http_x_p10_probe_id",start)
    s=s[:start]+"\n".join(maps)+"\n"+s[end:]
    s=s.replace("X-P10-Client-Identity "+CLIENT+";","X-P10-Client-Identity $p10_client_identity;").replace("X-P10-Client-Cert-SHA256 "+fingerprint(certs["client"])+";","X-P10-Client-Cert-SHA256 $p10_client_hash;")
    configs[0]["data"]["nginx.conf"]=s
    configs[2]["data"].pop("oauth_mcp.py")
    configs[2]["data"].update({n:source(n) for n in ("policy_mcp.py","policy_contracts.py","pdp_boundary_probe.py")})
    configs[3]["data"]["catalog.json"]=cat.model_dump_json()
    configs[4]["data"].update({n:source(n) for n in ("policy_probe.py","matrix_contract.py","policy_contracts.py")})
    configs[5]["data"]["catalog.json"]=cat.model_dump_json()
    rego=(HERE/"policies/authz.rego").read_text();system=(HERE/"policies/system_authz.rego").read_text()
    policy_data={"authz.rego":rego,"system_authz.rego":system,"data.json":json.dumps({"catalog":cat.model_dump()})}
    configs += [cm("p10-gate07-policy",PNS,policy_data),
                cm("p10-gate07-malformed",PNS,{**policy_data,"authz.rego":'package project10.authz\nimport rego.v1\ndecision := {"allow": "true"}\n'}),
                cm("p10-gate07-opa-trust",PNS,{"infra-trust.crt":(pem(certs["infra_ca"])+pem(certs["root"])).decode()})]
    for c in configs:c["immutable"]=True;c["metadata"]["labels"]={"project":"project10","managed-by":"gate07"}
    mcp=[rename(x) for x in old["03-mcp.json"]];gateway=[rename(x) for x in old["04-gateway.json"]]
    idp=copy.deepcopy(old["02-keycloak.json"])
    idp[0]["spec"]["template"]["spec"]["volumes"][0]["secret"]["secretName"]=SECRETS["keycloak"][1]
    # Original issuer selector, realm secret and service remain intact.
    ps=mcp[0]["spec"]["template"]["spec"];c=ps["containers"][0];c["args"]=["/code/policy_mcp.py"]
    c["volumeMounts"].append(mount("pdp-client","/pdp-client"));ps["volumes"].append(volume("pdp-client","secret",SECRETS["pdp-client"][1]))
    h=hashlib.sha256(json.dumps(configs,sort_keys=True).encode()).hexdigest()
    for x in (mcp[0],gateway[0],idp[0]):x["spec"]["template"]["metadata"].setdefault("annotations",{})["project10/gate07-config-sha256"]=h
    container={"name":"opa","image":cfg.opa_image,"command":["/opa"],"args":["run","--server","--addr=https://0.0.0.0:8443",
        "--authentication=tls","--authorization=basic","--tls-cert-file=/tls/tls.crt","--tls-private-key-file=/tls/tls.key",
        "--tls-ca-cert-file=/trust/infra-trust.crt","--log-level=error","/policy/authz.rego","/policy/system_authz.rego","/policy/data.json"],
        "ports":[{"name":"https","containerPort":8443}],"readinessProbe":{"tcpSocket":{"port":8443},"periodSeconds":3},
        "volumeMounts":[mount("policy","/policy"),mount("tls","/tls"),mount("trust","/trust")]}
    vols=[volume("policy","configMap","p10-gate07-policy"),volume("tls","secret",SECRETS["opa"][1]),volume("trust","configMap","p10-gate07-opa-trust")]
    opa={"apiVersion":"apps/v1","kind":"Deployment","metadata":meta("opa-pdp",PNS),"spec":{"replicas":1,"strategy":{"type":"Recreate"},
        "selector":{"matchLabels":OPA_LABELS},"template":{"metadata":{"labels":OPA_LABELS,"annotations":{"project10/catalog-sha256":cat.revision}},
        "spec":pod(container,vols,"opa-sa","Always")}}}
    svc=prev.service("opa-pdp",PNS,OPA_LABELS,8443);svc["metadata"]=meta("opa-pdp",PNS)
    bad=copy.deepcopy(opa);bad["spec"]["template"]["spec"]["volumes"][0]["configMap"]["name"]="p10-gate07-malformed"
    bad["spec"]["template"]["metadata"]["annotations"]={"project10/fault":"malformed"}
    per,test=policies(cfg,g1,prior)
    out={"00-config.json":configs,"01-opa-policies.json":per,"02-keycloak.json":idp,
          "03-opa.json":[opa,svc],"04-mcp.json":mcp,"05-gateway.json":gateway,"06-probe-policy.json":test}
    for i,mode in enumerate(("matrix","unavailable","malformed","after"),7):
        j=rename(old["06-exercise.json"][0])
        j["metadata"]=meta("p10-gate07-"+mode+"-"+cfg.run_id,TEST_NS)
        j["spec"]["template"]["metadata"]["labels"]["managed-by"]="gate07"
        j["spec"]["activeDeadlineSeconds"]=360
        j["spec"]["template"]["spec"]["volumes"].append(volume("other","secret",SECRETS["other-client"][1]))
        c=j["spec"]["template"]["spec"]["containers"][0];c["command"]=["python","/probe/policy_probe.py"];c["args"]=[mode];c["volumeMounts"].append(mount("other","/other"))
        out[f"{i:02d}-{mode}.json"]=[j]
    out["fault-malformed.json"]=[bad]
    return out
