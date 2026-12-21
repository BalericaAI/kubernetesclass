"""Gate09: exact policy inventory, declared matrix, public-only predecessor reconstruction."""
import sys, json, hashlib, copy, ipaddress
from pathlib import Path
from datetime import timedelta
from pydantic import BaseModel, ConfigDict, Field
HERE=Path(__file__).resolve().parents[1];BASE=HERE.parent
sys.path[:0]=[str(BASE/n/"scripts") for n in ("gate08","gate07","gate06","gate05","gate04","gate03","gate02","gate01")]
import gate08_common as g8
import gate07_common as g7
import gate06_common as g6
import gate05_common as g5
import gate02_common as g2c
import gate03_common as g3c
from gate01_common import NAMES,read_config,manifest_groups
from gate04_common import pod,volume,mount,peer,np,port,dns,subset,safe_pod,render,digest
from gateway_contracts import GW_NS,MCP_NS,TEST_NS,loadcrt,fingerprint,now,pem,require
from upstream_contracts import Settings as G4,Gate05Settings
from oauth_contracts import Settings as G6,Directory
from pki_contracts import Settings as G3
from validate_gate01 import kget,run,report_check,ok,preflight,baseline,cmd_json
OBS="p10-observability"; PKI="p10-pki"; ID=g7.IDNS; PDP=g7.PNS
SA="gate09-probe-sa"; RATE_SECRET="p10-gate09-falcon-enrollment"; ACTIVE_SECRETS={k:(ns,n.replace("gate08","gate09")) for k,(ns,n) in g8.SECRETS.items()}; GATE="project10.example/never-ready-probe"
ROLE="p10-gate09-role"; PROBE_RUN="p10-gate09-run"
AGENT={"project":"project10",ROLE:"agent"}; VERTEX={"project":"project10",ROLE:"vertex"}
# service name, namespace, service port, target port, policy labels
TARGETS={
 "gateway":("mcp-gateway",GW_NS,443,8443,g5.GW),
 "mcp":("mcp-server",MCP_NS,8443,8443,g5.MCP),
 "pki":("openbao",PKI,8200,8200,g3c.LABELS),
 "identity":("keycloak",ID,8443,8443,g7.IDP),
 "opa":("opa-pdp",PDP,8443,8443,g7.OPA_LABELS),
 "falcon":("falcon","p10-falcon",8080,8080,g2c.labels("falcon")),
 "lindworm":("lindworm","p10-lindworm",8080,8080,g2c.labels("lindworm")),
}
SOURCES={**{k:(v[1],v[4]) for k,v in TARGETS.items()},"agent":(OBS,AGENT),"vertex":(OBS,VERTEX),"untrusted":(TEST_NS,{"project":"project10",ROLE:"untrusted"})}
ALLOW={"gateway":{"mcp"},"mcp":{"pki","identity","opa","falcon","lindworm"},"agent":{"gateway","identity","pki"}}
class Settings(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    run_id:str=Field(pattern=r"^[a-f0-9]{10}$")
def args(p):
    for i in range(1,9):
        n=f"gate{i:02}"
        p.add_argument("--"+n+"-config",default=str(BASE/n/"config"/(n+".local.json")))
        p.add_argument("--"+n+"-report",default=str(BASE/n/"evidence/live.json"))
    for n in ("config","public","leaves","fresh-leaves","directory"):p.add_argument("--"+n,required=True)
def meta(n,ns):return {"name":n,"namespace":ns,"labels":{"project":"project10","managed-by":"gate09"}}
def cm(n,ns,data):return {"apiVersion":"v1","kind":"ConfigMap","metadata":meta(n,ns),"immutable":True,"data":data}
def p(n,ns,labels,direction,rules):
    x=np(n,ns,labels,direction,rules);x["metadata"]=meta(n,ns);return x
def policy_sets(cfg,g1,facts):
    # Exact independently declared agent paths; Vertex job does NOT inherit these.
    out=[p("gate09-agent-egress",OBS,AGENT,"egress",[dns(g1),*[
        {"to":[peer(TARGETS[k][1],TARGETS[k][4])],"ports":port(TARGETS[k][3])}
        for k in ("gateway","identity","pki")]])]
    for k in ("gateway","identity","pki"):
        _,ns,_,tp,labels=TARGETS[k]
        out.append(p("gate09-agent-"+k+"-ingress",ns,labels,"ingress",[{"from":[peer(OBS,AGENT)],"ports":port(tp)}]))
    # Use the documented metadata route appropriate for CNI, plus Google API VIP.
    cidr,ports=("169.254.169.254/32",[80,8080]) if facts["dataplane_v2"] else ("169.254.169.252/32",[987,988])
    out.append(p("gate09-vertex-egress",OBS,VERTEX,"egress",[dns(g1),
      {"to":[{"ipBlock":{"cidr":cidr}}],"ports":[{"protocol":"TCP","port":n} for n in ports]},
      {"to":[{"ipBlock":{"cidr":g1.google_api_cidr}}],"ports":port(443)}]))
    return out
def harden_nginx(s):
    # Only scoped additive modifications to the Gate08 security boundary.
    require(s.count("    access_log /dev/stdout p10_json;")==1 and s.count("        location = /mcp {")==1 and "$p10_client_identity" in s,"Unexpected Gate08 config")
    s=s.replace('"duration_seconds":$request_time}', '"duration_seconds":$request_time,"rate_limit":"$limit_req_status","connection_limit":"$limit_conn_status"}')
    require('"rate_limit":"$limit_req_status"' in s,"Log format")
    s=s.replace("    access_log /dev/stdout p10_json;",'''    # Stable authenticated identity, not transient key serial or source IP.
    limit_req_zone $p10_client_identity zone=p10_identity_rate:1m rate=5r/s;
    limit_conn_zone $p10_client_identity zone=p10_identity_conn:1m;
    limit_req_status 429;
    limit_conn_status 429;
    access_log /dev/stdout p10_json;''')
    return s.replace("        location = /mcp {","        location = /mcp {\n            limit_req zone=p10_identity_rate burst=6 nodelay;\n            limit_conn p10_identity_conn 24;")
def load(a,checks):
    g1,_,h1,facts=g2c.gate01_guard(BASE/"gate01",a.gate01_config,a.gate01_report,checks)
    require(ok(checks),"Gate01 guard")
    reports={1:(h1,json.loads(Path(a.gate01_report).read_bytes()))}
    for i in range(2,9):
        n=f"gate{i:02}";h,r=g3c.previous_report(getattr(a,n+"_report"),f"{i:02}",getattr(a,n+"_config"))
        require(r.get(f"gate{i-1:02}_evidence_sha256")==reports[i-1][0],"Broken predecessor chain");reports[i]=h,r
    g2,_=g2c.load_settings(a.gate02_config,g1);g3=G3.model_validate_json(Path(a.gate03_config).read_bytes())
    g4=G4.model_validate_json(Path(a.gate04_config).read_bytes());g5cfg=Gate05Settings.model_validate_json(Path(a.gate05_config).read_bytes())
    g6cfg=G6.model_validate_json(Path(a.gate06_config).read_bytes());g7cfg=g7.Gate07Settings.model_validate_json(Path(a.gate07_config).read_bytes())
    g8cfg=g8.Gate08Settings.model_validate_json(Path(a.gate08_config).read_bytes())
    cfg=Settings.model_validate_json(Path(a.config).read_bytes())
    directory=Directory.model_validate_json(Path(a.directory).read_bytes()).checked()
    facts8=reports[8][1]["facts"]
    require(facts8["directory_sha256"]==digest(a.directory) and facts8["policy_revision"]==g7.catalog(directory).revision,"Identity/policy drift")
    require(facts8["consecutive_spki_changes_per_identity"]==3 and facts8["distinct_public_keys"]==9,"Gate08 rekey evidence required")
    certs={k:loadcrt(Path(a.public)/f) for k,f in {"root":"root.crt","client_ca":"pki-client.crt","infra_ca":"pki-infra.crt","bootstrap-root":"bootstrap-root.crt"}.items()}
    facts3=reports[3][1]["facts"]
    require(facts3["public_root_sha256"]==fingerprint(certs["root"]) and facts3["issuing_ca_sha256"]=={"pki-client":fingerprint(certs["client_ca"]),"pki-infra":fingerprint(certs["infra_ca"])},"CA drift")
    for k in ("gateway","client","upstream-client","mcp-server","other-peer","other-client","keycloak","opa","pdp-client"):
        certs[k]=loadcrt(Path(a.leaves)/(k+".crt"))
    require(facts8["leaf_fingerprints"]=={k:fingerprint(certs[k]) for k in g8.SECRETS},"Not the Gate08 infrastructure public certificates")
    old=g8.objects(g8cfg,g1,g2,g4,g6cfg,g7cfg,certs,directory)
    # Permanent rules retained exactly as instructed by Gates 02–08 cleanup.
    keep={"gate02-mcp-egress","gate02-falcon-ingress","gate02-lindworm-ingress"}
    old2=g2c.groups(g2,g1)
    per=[p for p in old2["00-policies.json"] if p["metadata"]["name"] in keep]+g5.policies(g5cfg,g1)[:2]+g6.policies(g6cfg,g1)[:2]+g7.policies(g7cfg,g1,g6cfg)[0]
    per += [p for ps in g8.policies(g8cfg,g1).values() for p in ps if p["metadata"]["name"] in {"gate08-mcp-bao-egress","gate08-bao-mcp-ingress"}]
    operational=[*old2["01-backends.json"],*g3c.objects(g3)["01-service.json"],*g3c.objects(g3)["02-openbao.json"],*g3c.objects(g3)["00-storage-config.json"],
       *old["00-config.json"][:4],*old["03-keycloak.json"],*old["04-opa.json"],*old["05-mcp.json"],*old["06-gateway.json"]]
    # Gate08 deliberately retains the Gate07 policy and trust ConfigMaps.
    old7=g7.objects(g7cfg,g1,g2,g4,g6cfg,certs,directory)
    operational += [x for x in old7["00-config.json"] if x["metadata"]["name"] in {"p10-gate07-policy","p10-gate07-opa-trust"}]
    # Refresh six transport credentials, preserving identities, issuing CAs, applications and policy.
    # Public-only verification: private key correspondence is enforced by TLS secret creation and live TLS.
    from gateway_contracts import x509,spki,p384,name,ExtendedKeyUsageOID,ca_check,ROOT_CN,CLIENT_CA_CN,INFRA_CA_CN,validate_chain
    from upstream_contracts import PROFILE
    from oauth_contracts import KC_HOST,OTHER
    from policy_contracts import OPA_HOST,PDP_CLIENT
    ca_check(certs["root"],ROOT_CN,1);ca_check(certs["client_ca"],CLIENT_CA_CN,0,certs["root"]);ca_check(certs["infra_ca"],INFRA_CA_CN,0,certs["root"])
    fresh={k:v for k,v in certs.items() if k in ("root","client_ca","infra_ca","bootstrap-root")}
    profile={**PROFILE,"keycloak":(KC_HOST,"infra_ca",ExtendedKeyUsageOID.SERVER_AUTH),"other-client":(OTHER,"client_ca",ExtendedKeyUsageOID.CLIENT_AUTH),
             "opa":(OPA_HOST,"infra_ca",ExtendedKeyUsageOID.SERVER_AUTH),"pdp-client":(PDP_CLIENT,"infra_ca",ExtendedKeyUsageOID.CLIENT_AUTH)}
    for k,(cn,ca,eku) in profile.items():
        leaf=loadcrt(Path(a.fresh_leaves)/(k+".crt"));issuer=certs[ca];leaf.verify_directly_issued_by(issuer)
        require(leaf.subject==name(cn) and p384(leaf.public_key()) and issuer.not_valid_before_utc<=leaf.not_valid_before_utc<leaf.not_valid_after_utc<=issuer.not_valid_after_utc and 0<(leaf.not_valid_after_utc-leaf.not_valid_before_utc).total_seconds()<=1860,"New public leaf profile")
        require(not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)==[eku] and
          list(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)==[x509.DNSName(cn)],"New leaf SAN/EKU")
        usage=leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        require(usage.digital_signature and not usage.key_cert_sign and not usage.crl_sign and not usage.key_agreement,"New leaf usage")
        validate_chain(Path(a.fresh_leaves)/(k+"-chain.crt"),leaf,issuer)
        require(spki(leaf.public_key()) not in {spki(c.public_key()) for c in (*certs.values(),*fresh.values())},"Key reuse")
        fresh[k]=leaf
    f=g8.objects(g8cfg,g1,g2,g4,g6cfg,g7cfg,fresh,directory)
    def rebrand(obj):
        # Rename references to Gate08-specific immutable CMs and leaf Secrets only.
        # Never rewrite source code or the trust/identity values inside ConfigMaps.
        out=copy.deepcopy(obj)
        if out["kind"]=="ConfigMap":
            out["metadata"]["name"]=out["metadata"]["name"].replace("gate08","gate09")
            out["metadata"]["labels"]=meta(out["metadata"]["name"],out["metadata"]["namespace"])["labels"]
        if out["kind"]=="Deployment":
            for v in out["spec"]["template"]["spec"]["volumes"]:
                for typ,key in (("configMap","name"),("secret","secretName")):
                    if typ in v and v[typ][key].startswith("p10-gate08-"):v[typ][key]=v[typ][key].replace("gate08","gate09")
        return out
    conf=[rebrand(x) for x in f["00-config.json"][:4]]
    conf[0]["data"]["nginx.conf"]=harden_nginx(conf[0]["data"]["nginx.conf"])
    upgrade={"00-config.json":conf,"01-policies.json":policy_sets(cfg,g1,facts)}
    for i,oldgroup in enumerate(("03-keycloak.json","04-opa.json","05-mcp.json","06-gateway.json"),2):
        d=rebrand(f[oldgroup][0])
        d["spec"]["template"]["metadata"]["annotations"]["project10/gate09-refresh-sha256"]=hashlib.sha256(json.dumps(conf,sort_keys=True).encode()).hexdigest()
        upgrade[f"{i:02}-{oldgroup[3:]}"]=[d]
    replaces=[v[0] for k,v in upgrade.items() if k not in ("00-config.json","01-policies.json")]
    active=[x for x in operational if not (x["kind"]=="Deployment" and any(x["metadata"]["name"]==d["metadata"]["name"] for d in replaces))]
    active += conf+replaces # Retain old immutable public ConfigMaps until cleanup.
    checks.append({"check":"prior-gates-and-public-certificates","status":"PASS","detail":"Eight linked reports; exact old public fingerprints; fresh signed independent public leaves and stable policy"})
    return g1,g2,cfg,{**facts,"gate08_evidence_sha256":reports[8][0],"policy_revision":facts8["policy_revision"],
        "infrastructure_leaf_fingerprints":{k:fingerprint(fresh[k]) for k in ACTIVE_SECRETS}},fresh,per,operational,active,upgrade,directory
def job(cfg,g1,g2,source,targets,mode="matrix"):
    ns,labels=SOURCES[source];label={**labels,PROBE_RUN:cfg.run_id,"p10-gate09-probe":mode}
    vols=[volume("code","configMap","p10-gate09-probe"),volume("targets","configMap","p10-gate09-targets")]
    mounts=[mount("code","/code"),mount("targets","/targets")]
    sa="vertex-probe-sa" if source=="vertex" else SA
    image=g1.probe_image if source=="vertex" else g2.image
    env=[]
    if source=="vertex":
        env=[{"name":k,"value":v} for k,v in {"GCP_PROJECT":g1.project,"VERTEX_LOCATION":g1.vertex_location,"VERTEX_MODEL_ID":g1.model_id,"API_CIDR":g1.google_api_cidr}.items()]
    if mode=="rate":
        vols.extend([volume("public","configMap","p10-gate09-rate-public"),volume("credentials","secret",RATE_SECRET),{"name":"rotation","emptyDir":{"medium":"Memory","sizeLimit":"16Mi"}}])
        mounts.extend([mount("public","/public"),mount("credentials","/credentials"),{"name":"rotation","mountPath":"/rotation"}])
    c={"name":"probe","image":image,"command":["python","/code/"+("rate_probe.py" if mode=="rate" else "network_probe.py")],
       "args":[source,cfg.run_id,mode],"volumeMounts":mounts}
    if env:c["env"]=env
    ps=pod(c,vols,sa,"Never");ps["readinessGates"]=[{"conditionType":GATE}]
    if source=="vertex" and not targets["autopilot"]:ps["nodeSelector"]={"iam.gke.io/gke-metadata-server-enabled":"true"}
    return {"apiVersion":"batch/v1","kind":"Job","metadata":meta(f"p10-gate09-{mode}-{source}-{cfg.run_id}",ns),"spec":{"backoffLimit":0,"activeDeadlineSeconds":180,
        "template":{"metadata":{"labels":label},"spec":ps}}}
def sources_data():
    code={"network_probe.py":(HERE/"scripts/network_probe.py").read_text()}
    return code
def groups(cfg,g1,g2,targets,certs,directory,facts):
    nslist=sorted({ns for ns,_ in SOURCES.values()})
    config=[]
    for ns in nslist:
        config += [cm("p10-gate09-probe",ns,sources_data()),cm("p10-gate09-targets",ns,{"targets.json":json.dumps(targets,sort_keys=True)}),
        {"apiVersion":"v1","kind":"ServiceAccount","metadata":meta(SA,ns),"automountServiceAccountToken":False}]
    ratens=OBS
    code=next(c for c in config if c["metadata"]["namespace"]==ratens and c["metadata"]["name"]=="p10-gate09-probe")
    for k,base in {"rate_probe.py":HERE,"rotation_probe.py":BASE/"gate08","rotation_contracts.py":BASE/"gate08","rotator.py":BASE/"gate08","gateway_contracts.py":BASE/"gate04","gateway_probe.py":BASE/"gate04","oauth_contracts.py":BASE/"gate06"}.items():
        code["data"][k]=(base/"scripts"/k).read_text()
    config.append(cm("p10-gate09-rate-public",OBS,{**{k+".crt":pem(certs[k]).decode() for k in ("root","client_ca","bootstrap-root","gateway")},"directory.json":directory.model_dump_json()}))
    return {"00-config.json":config,
      "03-network-jobs.json":[job(cfg,g1,g2,s,targets) for s in SOURCES],"04-rate-job.json":[job(cfg,g1,g2,"agent",targets,"rate")]}

def snapshot(g1,facts):
    targets={}
    for t,(n,ns,sp,tp,labels) in TARGETS.items():
        svc=kget(g1,"service",n,ns);s=svc["spec"]
        require(s.get("type")=="ClusterIP" and s.get("selector")==labels and not s.get("publishNotReadyAddresses") and not s.get("externalIPs") and
          len(s["ports"])==1 and s["ports"][0]["port"]==sp and s["ports"][0]["targetPort"]==tp,"Unsafe Service")
        sip=str(ipaddress.IPv4Address(s["clusterIP"]))
        pods=[p for p in kget(g1,"pods",ns=ns)["items"] if subset(labels,p["metadata"].get("labels",{})) and PROBE_RUN not in p["metadata"].get("labels",{}) and not p["metadata"].get("deletionTimestamp")]
        require(len(pods)==1,"Expected one original application Pod");p_=pods[0];status=p_["status"];uid=p_["metadata"]["uid"]
        require(status["phase"]=="Running" and any(c["type"]=="Ready" and c["status"]=="True" for c in status.get("conditions",[])),"Target not ready")
        pip=str(ipaddress.IPv4Address(status["podIP"]))
        slices=cmd_json(["kubectl","--context",g1.context,"-n",ns,"get","endpointslices.discovery.k8s.io","-l","kubernetes.io/service-name="+n,"-o","json"])["items"]
        ready=[e for sl in slices for e in sl["endpoints"] if e.get("conditions",{}).get("ready") is True]
        require(len(ready)==1 and ready[0].get("targetRef",{}).get("uid")==uid and ready[0]["addresses"]==[pip],"Unexpected ready Service endpoint")
        targets[t]={"fqdn":n+"."+ns+".svc.cluster.local","service_ip":sip,"service_port":sp,"pod_ip":pip,"pod_port":tp,"pod_uid":uid,"service_uid":svc["metadata"]["uid"]}
    vip=str(ipaddress.ip_network(g1.google_api_cidr).network_address)
    return {"targets":targets,"google_api_ip":vip,"autopilot":facts["autopilot"]}

def verify_operational(g1,checks,operational,live=True):
    expected=operational.copy()
    for x in expected:
        kind=x["kind"];ns=x["metadata"]["namespace"];n=x["metadata"]["name"]
        def f(x=x,kind=kind,ns=ns,n=n):
            cur=kget(g1,kind.lower(),n,ns)
            if kind=="ConfigMap":return cur.get("data")==x["data"] and cur.get("immutable",False)==x.get("immutable",False),"Exact ConfigMap contents"
            if kind=="PersistentVolumeClaim":return subset(x["spec"],cur["spec"]) and cur["status"]["phase"]=="Bound","Private bound storage"
            if kind=="Service":return subset(x["spec"],cur["spec"]) and not cur["spec"].get("publishNotReadyAddresses") and not cur["spec"].get("externalIPs"),"Exact private Service"
            w=x["spec"];s=cur["spec"];st=cur["status"]
            require(w["selector"]==s["selector"] and w["replicas"]==s["replicas"]==1 and safe_pod(w["template"]["spec"],s["template"]["spec"]),"Deployment drift")
            require(subset(w["template"]["metadata"],s["template"]["metadata"]),"Deployment labels/annotations")
            candidates=[p for p in kget(g1,"pods",ns=ns)["items"] if subset(w["selector"]["matchLabels"],p["metadata"].get("labels",{})) and PROBE_RUN not in p["metadata"].get("labels",{}) and not p["metadata"].get("deletionTimestamp")]
            good=len(candidates)==1 and safe_pod(w["template"]["spec"],candidates[0]["spec"]) and subset(w["template"]["metadata"].get("annotations",{}),candidates[0]["metadata"].get("annotations",{}))
            ready=st.get("readyReplicas")==st.get("updatedReplicas")==1 and st.get("observedGeneration")==cur["metadata"]["generation"]
            # Expired prior TLS pods may be unready; exact spec is still mandatory before forward refresh.
            return good and (ready or (not live and n in ("mcp-gateway","mcp-server","keycloak","opa-pdp"))),"Exact hardened workload; current readiness required for active stage"
        report_check(checks,"operational-"+kind.lower()+"-"+n,f)
    for ns in NAMES:
        def inventory(ns=ns):
            wanted={x["metadata"]["name"] for x in expected if x["kind"]=="Service" and x["metadata"]["namespace"]==ns}
            got={x["metadata"]["name"] for x in kget(g1,"service",ns=ns)["items"]}
            dep={x["metadata"]["name"] for x in expected if x["kind"]=="Deployment" and x["metadata"]["namespace"]==ns}
            live={x["metadata"]["name"] for x in kget(g1,"deployment",ns=ns)["items"]}
            return wanted==got and dep==live and not kget(g1,"ingresses.networking.k8s.io",ns=ns)["items"],"Exact Services/Deployments; no Ingress"
        report_check(checks,"inventory-"+ns,inventory)

def secrets(g1,checks,live):
    for ns in NAMES:
        want={n for s,n in (ACTIVE_SECRETS if live else g8.SECRETS).values() if s==ns}
        if ns==PKI:want.add("openbao-listener-tls")
        if ns==ID:want.add("p10-gate06-realm")
        if live and ns==OBS:want.add(RATE_SECRET)
        def f(ns=ns,want=want):
            r=run(["kubectl","--context",g1.context,"-n",ns,"get","secrets","-o","name"])
            require(r.returncode==0,"Secret metadata unavailable")
            return set(r.stdout.splitlines())=={"secret/"+n for n in want},"Exact Secret name inventory; contents never requested"
        report_check(checks,"secrets-"+ns,f)

def prior_baseline(g1,checks,per,operational,cfg,facts,live=False):
    baseline(g1,checks,{"00-setup.json":per+(policy_sets(cfg,g1,facts) if live else [])},live=True)
    verify_operational(g1,checks,operational,live)
    secrets(g1,checks,live)
