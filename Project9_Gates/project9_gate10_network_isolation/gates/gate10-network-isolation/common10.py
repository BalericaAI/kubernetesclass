"""Gate 10 policy model; no cluster writes."""
from __future__ import annotations
import sys, json, re, ipaddress, copy, uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate09-gateway-integration"))
from common9 import *
v9=module("gate09_validator_gate10",ROOT/"gates/gate09-gateway-integration/validate.py")
PROTECTED=("ops","policy-system","falcon","lindworm")
TARGETS={"pep":("ops","pep-service",8080),"opa":("policy-system","opa-runtime-service",8181),"falcon":("falcon","falcon-service",12000),"lindworm":("lindworm","lindworm-service",3653)}
PROBES={"chopper":("security-testing","gate10-chopper"),"rogue-ops":("ops","gate10-rogue-ops")}
FILES10=FILES9
def args10(p):
    args9(p)
    p.add_argument("--new-credentials",type=Path,default=ROOT/"build/gate09-credentials")
    p.add_argument("--gate10-config",type=Path,default=ROOT/"build/gate10-config.local.yaml")
    p.add_argument("--gate10-output",type=Path,default=ROOT/"build/gate10")
def configs10(a):
    base=configs9(a);lab=base[0]; c=json.loads(a.gate10_config.read_text())
    if not isinstance(c,dict) or set(c)!={"gate09_run_id","gate09_acceptance_ref","network_review_ref","kong_selector","dns_review_ref"}:raise g1.ConfigError("Incorrect Gate 10 config")
    for k in ("gate09_run_id","gate09_acceptance_ref","network_review_ref","dns_review_ref"):g1.required_str(c,k)
    if not RUN_RE.fullmatch(c["gate09_run_id"]) or not c["gate09_run_id"].startswith("gate09-"+lab["lab_id"]+"-"):raise g1.ConfigError("Wrong final Gate 09 run")
    sel=c["kong_selector"]
    # Use a selector discovered from the approved live Kong Service, not a broad guess.
    if not isinstance(sel,dict) or not 1<=len(sel)<=12 or any(not isinstance(k,str) or not isinstance(v,str) or not re.fullmatch(r"[A-Za-z0-9_.\-/]{1,253}",k) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,63}",v) or v.startswith("REPLACE") for k,v in sel.items()):raise g1.ConfigError("Copy the exact reviewed Kong Service selector")
    if lab["kong"]["namespace"] in (*PROTECTED,"security-testing","kube-system"):raise g1.ConfigError("Require a separate Kong namespace")
    return (*base,c)
def accepted9(a,configs):
    *prev,c=configs
    lab=prev[0]
    m=verify_run(a.evidence_dir,c["gate09_run_id"],FILES9,v9.required("final"))
    if m.get("gate")!="09" or m.get("phase")!="final" or m.get("lab_id")!=lab["lab_id"] or m.get("case_count")!=60 or m.get("matched_backend_receipts")!=18:raise g1.CheckError("Gate 09 acceptance invalid")
    options=copy.copy(a);options.phase="final";options.previous_run=m["previous_run"]
    v=v9.Gate09(options,tuple(prev))
    v.prior()
    if m.get("plan")!=v.plan:raise g1.CheckError("Gate 09 plan mismatch")
    return v,m
def workload_labels(lab,name):
    if name=="pep":return g7.r7.labels7(lab,PEP_DEPLOY,"pep")
    if name=="opa":return labels(lab)
    return {"app.kubernetes.io/part-of":"project9-opa-runtime","app.kubernetes.io/name":name,"app.kubernetes.io/component":"backend","daneel.lab/id":lab["lab_id"]}
def selector(lab,ns,labels):
    # namespaceSelector AND podSelector in the same peer, not two OR-list items.
    n={"kubernetes.io/metadata.name":ns}
    if ns in PROTECTED:n["daneel.lab/id"]=lab["lab_id"]
    return {"namespaceSelector":{"matchLabels":n},"podSelector":{"matchLabels":labels}}
def metadata(lab,ns,name):
    return {"namespace":ns,"name":name,"labels":{"app.kubernetes.io/part-of":"project9-opa-runtime","app.kubernetes.io/component":"gate10-network","daneel.lab/id":lab["lab_id"]}}
def netpol(lab,ns,name,labels,direction=None,peers=None,ports=None):
    spec={"podSelector":{"matchLabels":labels} if labels else {},"policyTypes":[direction] if direction else ["Ingress","Egress"]}
    if direction:
        spec[direction.lower()]=[{("from" if direction=="Ingress" else "to"):peers,"ports":ports}]
    else:spec.update(ingress=[],egress=[])
    return {"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":metadata(lab,ns,"gate10-"+name),"spec":spec}
def policies(lab,c):
    out={}
    def add(o):
        m=o["metadata"];out[m["namespace"]+"--"+m["name"]+".yaml"]=o
    for ns in PROTECTED:add(netpol(lab,ns,"default-deny",{}))
    # Kong isn't isolated here. Restrict the PEP's ingress, not Kong's global egress.
    add(netpol(lab,"ops","allow-kong-to-pep",workload_labels(lab,"pep"),"Ingress",
               [selector(lab,lab["kong"]["namespace"],c["kong_selector"])],[{"protocol":"TCP","port":8080}]))
    for target in ("opa","falcon","lindworm"):
        ns,_,port=TARGETS[target];dest=workload_labels(lab,target);src=workload_labels(lab,"pep")
        add(netpol(lab,ns,"allow-pep-to-"+target,dest,"Ingress",[selector(lab,"ops",src)],[{"protocol":"TCP","port":port}]))
        add(netpol(lab,"ops","allow-pep-egress-"+target,src,"Egress",[selector(lab,ns,dest)],[{"protocol":"TCP","port":port}]))
    add(netpol(lab,"ops","allow-pep-dns",workload_labels(lab,"pep"),"Egress",
               [selector(lab,"kube-system",{"k8s-app":"kube-dns"})],[{"protocol":"UDP","port":53},{"protocol":"TCP","port":53}]))
    return out
def probe_objects(lab,p2):
    out={}
    for role,(ns,name) in PROBES.items():
        m=metadata(lab,ns,name);m["labels"]["app.kubernetes.io/name"]=name
        sa={"apiVersion":"v1","kind":"ServiceAccount","metadata":m,"automountServiceAccountToken":False}
        pod={"apiVersion":"v1","kind":"Pod","metadata":m,"spec":{"restartPolicy":"Never","serviceAccountName":name,"automountServiceAccountToken":False,"enableServiceLinks":False,
          "securityContext":g7.r7.pod_security(),"containers":[{"name":"probe","image":p2["kingdoms_image"],"imagePullPolicy":"IfNotPresent","command":["python","-c","import time; time.sleep(14400)"],"resources":{"requests":{"cpu":"25m","memory":"64Mi"},"limits":{"cpu":"100m","memory":"128Mi"}},"securityContext":g7.r7.container_security()}]}}
        out[name+"-sa.yaml"]=sa;out[name+"-pod.yaml"]=pod
    return out
def source10():
    files=[*sorted((ROOT/"gates/gate10-network-isolation").glob("*.py")),*sorted((ROOT/"tests/network").glob("gate10_*.py")),ROOT/"tests/unit/test_gate10_network.py"]
    return config_hash({str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in files})
def plan10(lab,c,m,pol,pods):
    return {"source_sha256":source10(),"lab_config_sha256":config_hash(lab),"gate10_config_sha256":config_hash(c),"gate09_run_id":c["gate09_run_id"],"gate09_plan":m["plan"],"objects":{n:config_hash(o) for n,o in {**pol,**pods}.items()}}
def cases10():
    # 20 independent logical checks; a pod target includes every Ready replica.
    rows=[("A01","kong","pep","edge",True),("A02","pep","opa","both",True),("A03","pep","falcon","both",True),("A04","pep","lindworm","both",True)]
    for dest in TARGETS:
        rows.append((f"B{len(rows)-3:02}","chopper",dest,"service",False))
        rows.append((f"B{len(rows)-3:02}","chopper",dest,"pods",False))
    for dest in TARGETS:rows.append((f"B{len(rows)-3:02}","rogue-ops",dest,"service",False))
    for src,dst in (("falcon","lindworm"),("falcon","opa"),("lindworm","falcon"),("lindworm","opa")):
        rows.append((f"B{len(rows)-3:02}",src,dst,"both",False))
    return rows
