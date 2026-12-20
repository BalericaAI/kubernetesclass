"""Gate 09 chain and exact cutover manifests."""
from __future__ import annotations
import copy,json,re,sys,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate08-distributed-authz"))
from common8 import *
v8=module("gate08_validator_gate09",ROOT/"gates/gate08-distributed-authz/validate.py")
g3c=module("gate03_contract_gate09",ROOT/"gates/gate03-kong-authentication/gate03_common.py")
sys.path.append(str(ROOT/"gates/gate03-kong-authentication"))
g3v=module("gate03_validator_gate09",ROOT/"gates/gate03-kong-authentication/validate.py")
cred3=module("gate03_credential_gate09",ROOT/"gates/gate03-kong-authentication/credentials.py")
FILES9=FILES8
NAMESPACE="ops"; INGRESS="gate09-pep"; PLUGIN9="gate09-key-auth"
TLS9="gate09-pep-server"; CLIENT9="gate09-kong-client"; CA9="gate09-pep-server-ca"; EDGE9="gate09-edge-tls"
CHOPPER="gate09-chopper-key-v1"; NEWKEY="gate09-chewbacca-key-v3"
USERS=("chewbacca","darth-malgus","hk-47","chopper")
def source9():
    paths=[*sorted((ROOT/"apps/pep/gate09").glob("*.py")),ROOT/"apps/pep/Dockerfile.gate09",ROOT/"apps/pep/Dockerfile.gate09.dockerignore"]
    return config_hash({"gate08_source":source8(),**{str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in paths}})
def args9(p):
    args8(p)
    p.add_argument("--gate09-config",type=Path,default=ROOT/"build/gate09-config.local.yaml")
    p.add_argument("--gate09-output",type=Path,default=ROOT/"build/gate09")
    p.add_argument("--credentials",type=Path,default=ROOT/"build/gate03/credentials")
def configs9(a):
    base=configs8(a);lab=base[0]; c=json.loads(a.gate09_config.read_text())
    fields={"gate08_run_id","gate08_acceptance_ref","runtime_image","source_sha256","kic_review_ref","upstream_hostname","server_ca_sha256","client_ca_sha256","tls_dir","local_pep_port"}
    if not isinstance(c,dict) or set(c)!=fields:raise g1.ConfigError("Invalid Gate 09 configuration")
    for k in fields-{"local_pep_port"}:g1.required_str(c,k)
    if not RUN_RE.fullmatch(c["gate08_run_id"]) or not c["gate08_run_id"].startswith("gate08-"+lab["lab_id"]+"-"):raise g1.ConfigError("Wrong Gate 08 run")
    if not DIGEST_RE.fullmatch(c["runtime_image"]) or c["source_sha256"]!=source9():raise g1.ConfigError("Pin reviewed source and image")
    if not all(re.fullmatch("[0-9a-f]{64}",c[k]) for k in ("server_ca_sha256","client_ca_sha256")) or c["server_ca_sha256"]==c["client_ca_sha256"]:raise g1.ConfigError("Use independent CAs")
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+",c["upstream_hostname"]) or len(c["upstream_hostname"])>253:raise g1.ConfigError("Use exact reviewed Kong upstream TLS hostname")
    if type(c["local_pep_port"]) is not int or not 1024<=c["local_pep_port"]<=65535 or c["local_pep_port"] in (base[2]["local_https_port"],base[3]["local_https_port"]):raise g1.ConfigError("Choose distinct local PEP port")
    return (*base,c)
def tls_dir(c9):return ROOT/c9["tls_dir"]
def prior9(a,lab,p2,p3,c4,c5,c6,c7,c8,c9):
    old,raw,m6,m7,ns=prior8(a,lab,p2,p3,c4,c5,c6,c7,c8);rel,new=release8(old,raw)
    runs=v8.r8.load_plan(a,lab,c8,rel)
    ref=c9["gate08_run_id"];hist=[]
    for phase in ("final","outage","baseline","preflight"):
        if not isinstance(ref,str) or not ref.startswith("gate08-"+lab["lab_id"]+"-"):raise g1.CheckError("Wrong accepted Gate 08 chain")
        m=verify_run(a.evidence_dir,ref,FILES8,v8.required(phase))
        want={"gate":"08","phase":phase,"lab_id":lab["lab_id"],"gate07_run_id":c8["gate07_run_id"],"source_sha256":source8(),
              "gate08_config_sha256":config_hash(c8),"lab_config_sha256":config_hash(lab),"revision":rel["revision"],"runs":runs}
        if any(m.get(k)!=v for k,v in want.items()):raise g1.CheckError("Gate 08 acceptance mismatch")
        hist.append(m);ref=m.get("previous_run")
    if ref is not None or hist[0]["case_count"]!=48 or hist[0]["matched_backend_receipts"]!=22:raise g1.CheckError("Gate 08 final proof incomplete")
    m3=verify_run(a.evidence_dir,c4["gate03_run_id"],g3c.G3_FILES,{f"G03-{n:02}" for n in range(1,18)})
    if m3.get("gate")!="03" or m3.get("phase")!="final" or m3.get("lab_id")!=lab["lab_id"] or m3.get("gate03_config_sha256")!=config_hash(p3):raise g1.CheckError("Original edge evidence mismatch")
    return old,raw,rel,new,hist[0],m3,runs
def meta9(lab,name,ns=NAMESPACE,annotations=None):
    m={"name":name,"namespace":ns,"labels":{"app.kubernetes.io/part-of":"project9-opa-runtime","app.kubernetes.io/component":"gate09-gateway","daneel.lab/id":lab["lab_id"]}}
    if annotations:m["annotations"]=annotations
    return m
def objects9(lab,p2,p3,c4,c7,c8,c9,old,rel,raw,runs):
    prev=v8.r8.objects8(lab,p2,c4,c7,c8,old,rel,raw,runs)
    dep=copy.deepcopy(prev["pep-deployment.yaml"])
    tpl=dep["spec"]["template"]; tpl["metadata"]["annotations"]["daneel.lab/source-sha256"]=c9["source_sha256"]
    spec=tpl["spec"]; spec["volumes"].append({"name":"upstream-tls","secret":{"secretName":TLS9,"defaultMode":288}})
    c=spec["containers"][0];c["image"]=c9["runtime_image"]
    c["env"].append({"name":"KONG_CLIENT_CA_SHA256","value":c9["client_ca_sha256"]})
    c["volumeMounts"].append({"name":"upstream-tls","mountPath":"/run/pep-upstream-tls","readOnly":True})
    for k in ("startupProbe","livenessProbe","readinessProbe"):
        q=c[k];q.pop("httpGet");q["tcpSocket"]={"port":"http"}
    svc=copy.deepcopy(g7.r7.objects7(lab,p2,c7,old,str(uuid.uuid4()))["pep-service.yaml"])
    svc["metadata"]["annotations"]={"konghq.com/protocol":"https","konghq.com/client-cert":CLIENT9,
        "konghq.com/tls-verify":"true","konghq.com/ca-certificates-configmaps":CA9,"konghq.com/host-header":c9["upstream_hostname"],
        "konghq.com/retries":"0","konghq.com/connect-timeout":"2000","konghq.com/read-timeout":"8000","konghq.com/write-timeout":"3000"}
    plugin={"apiVersion":"configuration.konghq.com/v1","kind":"KongPlugin","metadata":meta9(lab,PLUGIN9),"plugin":"key-auth","config":dict(g3c.KEY_CONFIG)}
    ingress={"apiVersion":"networking.k8s.io/v1","kind":"Ingress","metadata":meta9(lab,INGRESS,annotations={"konghq.com/plugins":PLUGIN9,
        "konghq.com/protocols":"https","konghq.com/strip-path":"false","konghq.com/preserve-host":"false","konghq.com/https-redirect-status-code":"426"}),
        "spec":{"ingressClassName":p3["ingress_class"],"tls":[{"hosts":[p3["hostname"]],"secretName":EDGE9}],
                "rules":[{"host":p3["hostname"],"http":{"paths":[{"path":"/"+r,"pathType":"Prefix","backend":{"service":{"name":PEP_SVC,"port":{"number":8080}}}} for r in ("falcon","lindworm")]}}]}}
    chopper={"apiVersion":"configuration.konghq.com/v1","kind":"KongConsumer","metadata":meta9(lab,"gate09-chopper","security-testing",{"kubernetes.io/ingress.class":p3["ingress_class"]}),"username":"chopper","credentials":[CHOPPER]}
    ca=(tls_dir(c9)/"server-ca.crt").read_bytes()
    if sha(ca)!=c9["server_ca_sha256"]:raise g1.CheckError("Approved server CA bytes differ")
    ca_m=meta9(lab,CA9,annotations={"kubernetes.io/ingress.class":p3["ingress_class"]});ca_m["labels"]["konghq.com/ca-cert"]="true"
    cm={"apiVersion":"v1","kind":"ConfigMap","metadata":ca_m,"immutable":True,"data":{"ca.crt":ca.decode(),"id":str(uuid.uuid5(uuid.NAMESPACE_DNS,lab["lab_id"]+"-gate09-"+c9["server_ca_sha256"]))}}
    return {"pep-deployment.yaml":dep,"pep-service.yaml":svc,"key-auth.yaml":plugin,"target-ingress.yaml":ingress,"chopper-consumer.yaml":chopper,"server-ca.yaml":cm}
