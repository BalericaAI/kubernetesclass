"""Gate 11 uses the approved Gate 10 identities and validated prior evidence."""
from __future__ import annotations
import sys,json,copy,re,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate10-network-isolation"))
from common10 import *
v10=module("gate10_validator_gate11",ROOT/"gates/gate10-network-isolation/validate.py")
sys.path.insert(0,str(ROOT/"apps/intelligence"))
sys.path.insert(0,str(ROOT/"apps/pep"))
from gate11.schemas import Config,Observation,Probe,Target,uuid_for
from gate11.schemas import digest as event_digest
OBS="security-observability";NAME="gate11-observer";PVC="gate11-evidence";CM="gate11-config"
FILES11=FILES10|{"observer-snapshot.json"}
def source11():
    paths=[*sorted((ROOT/"apps/intelligence/gate11").glob("*.py")),ROOT/"apps/intelligence/Dockerfile.gate11",ROOT/"apps/intelligence/Dockerfile.gate11.dockerignore",ROOT/"apps/intelligence/requirements.gate11.txt",ROOT/"apps/pep/pep/schemas.py",ROOT/"apps/pep/pep/telemetry.py"]
    return config_hash({str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in paths})
def args11(p):
    args10(p)
    p.add_argument("--gate11-config",type=Path,default=ROOT/"build/gate11-config.local.yaml")
    p.add_argument("--gate11-output",type=Path,default=ROOT/"build/gate11")
def configs11(a):
    base=configs10(a);lab=base[0];c=json.loads(a.gate11_config.read_text())
    if not isinstance(c,dict) or set(c)!={"gate10_run_id","gate10_acceptance_ref","observer_review_ref","storage_class","runtime_image","source_sha256"}:raise g1.ConfigError("Wrong Gate 11 config")
    for k in c:g1.required_str(c,k)
    if not RUN_RE.fullmatch(c["gate10_run_id"]) or not c["gate10_run_id"].startswith("gate10-"+lab["lab_id"]+"-"):raise g1.ConfigError("Wrong Gate 10 run ID")
    if not DIGEST_RE.fullmatch(c["runtime_image"]) or c["source_sha256"]!=source11():raise g1.ConfigError("Pin reviewed observer image and source")
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}",c["storage_class"]):raise g1.ConfigError("Use approved storage class")
    return (*base,c)
def accepted10(a,configs):
    *prev,c=configs;lab=prev[0]
    m=verify_run(a.evidence_dir,c["gate10_run_id"],FILES10,v10.required("final"))
    want={"gate":"10","phase":"final","lab_id":lab["lab_id"],"network_case_count":20,"tcp_permitted":4,"tcp_blocked":16,"edge_case_count":40,"matched_backend_receipts":18}
    if any(m.get(k)!=v for k,v in want.items()):raise g1.CheckError("Accepted Gate 10 incomplete")
    opt=copy.copy(a);opt.phase="final";opt.previous_run=m["previous_run"]
    v=v10.Gate10(opt,tuple(prev));v.prior()
    if m.get("plan")!=v.plan:raise g1.CheckError("Gate 10 plan mismatch")
    return v,m
def evidence_rows(a,m):
    path=a.evidence_dir/m["run_id"]/"sanitized-events.jsonl"
    raw=path.read_bytes()
    if len(raw)>1024*1024:raise g1.CheckError("Accepted proof too large")
    return [json.loads(line) for line in raw.splitlines()],sha(raw)
def observation(m,h,p):
    return Observation(event_id=uuid_for(m["run_id"],p.case_id,p.code),observed_at=m["timestamp"],origin="accepted",source_ref=m["run_id"],source_sha256=h,payload=p)
def config_for(a,lab,v,m):
    rows,h=evidence_rows(a,m);out=[]
    expected={i:(src,dst,mode) for i,src,dst,mode,allowed in cases10() if not allowed}
    blocked=[r for r in rows if r.get("kind")=="network" and r.get("case_id") in expected]
    if len(blocked)!=16 or {r["case_id"] for r in blocked}!=set(expected):raise g1.CheckError("Missing network proof")
    for r in blocked:
        i=r["case_id"];src,dst,mode=expected[i]
        if (r["source"],r["target"],r["target_mode"],r["expected"],r["observed"])!=(src,dst,mode,"block","timeout") or not v10.judge(r["attempts"],v10.expected_addresses(m["targets"][dst],mode),False):raise g1.CheckError("Wrong network proof")
        out.append(observation(m,h,Probe(code="network_blocked",case_id=i,source_role=src,resource=dst)))
    m9=v.m9;rows,h=evidence_rows(a,m9)
    ex={x[0]:x for x in v9.edge.cases(True) if x[6] in ("spoof","spoof-no-key")}
    chosen=[r for r in rows if r["case_id"] in ex]
    if len(chosen)!=4 or {r["case_id"] for r in chosen}!=set(ex):raise g1.CheckError("Missing spoof proof")
    for r in chosen:
        i=r["case_id"];_,p,resource,op,_,_,_,status,_=ex[i]
        if (r["principal"],r["resource"],r["operation"],r["status"],r["backend_event_id"])!=(p,resource,op,status,None):raise g1.CheckError("Wrong spoof proof")
        out.append(observation(m9,h,Probe(code="spoof_denied",case_id=i,trace_id=r["trace_id"],principal=p,resource=resource,source_role="edge",status=status)))
    m8=v.v.m8;rows,h=evidence_rows(a,m8);outage=[r for r in rows if r["run_id"]==m8["runs"]["outage"]]
    v8.records8(outage,"outage",m8["runs"]["outage"],m8["revision"])
    for r in outage:
        out.append(observation(m8,h,Probe(code="policy_unavailable",case_id="outage-"+str(r["case_id"]),trace_id=r["trace_id"],principal=r["principal"],resource=r["resource"],source_role="gate08-probe",status=503)))
    if len(out)!=24:raise g1.CheckError("Unexpected accepted seed count")
    targets=[]
    for role in ("pep","falcon","lindworm"):
        p=m["targets"][role]["pods"]
        if len(p)!=1:raise g1.CheckError("Expected one observed workload per role")
        p=p[0];targets.append(Target(role=role,namespace=p["namespace"],pod=p["name"],uid=p["uid"],container="pep" if role=="pep" else "kingdoms"))
    return Config(lab_id=lab["lab_id"],approved_revision=m8["revision"],live_since=m["timestamp"],poll_seconds=15,targets=targets,accepted=out)
def meta11(lab,ns,name):
    return {"name":name,"namespace":ns,"labels":{"app.kubernetes.io/part-of":"project9-opa-runtime","app.kubernetes.io/component":"gate11-observer","app.kubernetes.io/name":NAME,"daneel.lab/id":lab["lab_id"]}}
def objects11(lab,c,config):
    m=lambda name,ns=OBS:meta11(lab,ns,name)
    sa={"apiVersion":"v1","kind":"ServiceAccount","metadata":m(NAME),"automountServiceAccountToken":False}
    pvc={"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":m(PVC),"spec":{"accessModes":["ReadWriteOnce"],"volumeMode":"Filesystem","storageClassName":c["storage_class"],"resources":{"requests":{"storage":"1Gi"}}}}
    cm={"apiVersion":"v1","kind":"ConfigMap","metadata":m(CM),"immutable":True,"data":{"config.json":config.model_dump_json()}}
    ls=m(NAME)["labels"];dep={"apiVersion":"apps/v1","kind":"Deployment","metadata":m(NAME),"spec":{"replicas":1,"strategy":{"type":"Recreate"},"selector":{"matchLabels":ls},"template":{"metadata":{"labels":ls,"annotations":{"daneel.lab/source-sha256":c["source_sha256"],"daneel.lab/config-sha256":event_digest(config.model_dump(mode="json"))}},"spec":{"serviceAccountName":NAME,"automountServiceAccountToken":False,"enableServiceLinks":False,"securityContext":{**g7.r7.pod_security(),"fsGroup":65532},"containers":[{"name":"observer","image":c["runtime_image"],"imagePullPolicy":"IfNotPresent","securityContext":g7.r7.container_security(),"resources":{"requests":{"cpu":"100m","memory":"128Mi"},"limits":{"cpu":"500m","memory":"512Mi"}},"volumeMounts":[{"name":"config","mountPath":"/config","readOnly":True},{"name":"evidence","mountPath":"/evidence"},{"name":"api-identity","mountPath":"/var/run/secrets/kubernetes.io/serviceaccount","readOnly":True}],"readinessProbe":{"exec":{"command":["python","-m","gate11.ready"]},"periodSeconds":10,"timeoutSeconds":5,"failureThreshold":3}}],"volumes":[{"name":"config","configMap":{"name":CM,"defaultMode":292}},{"name":"evidence","persistentVolumeClaim":{"claimName":PVC}},{"name":"api-identity","projected":{"defaultMode":288,"sources":[{"serviceAccountToken":{"path":"token","expirationSeconds":3600}},{"configMap":{"name":"kube-root-ca.crt","items":[{"key":"ca.crt","path":"ca.crt"}]}}]}}]}}}}
    out={"observer-sa.yaml":sa,"evidence-pvc.yaml":pvc,"intelligence-config.yaml":cm,"intelligence-deployment.yaml":dep}
    for t in config.targets:
        out[t.namespace+"-observer-role.yaml"]={"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":m(NAME,t.namespace),"rules":[{"apiGroups":[""],"resources":["pods","pods/log"],"resourceNames":[t.pod],"verbs":["get"]}]}
        out[t.namespace+"-observer-binding.yaml"]={"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":m(NAME,t.namespace),"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":NAME},"subjects":[{"kind":"ServiceAccount","name":NAME,"namespace":OBS}]}
    return out
def plan11(lab,c,m,config,objects):
    verifier=[*sorted((ROOT/"gates/gate11-security-intelligence").glob("*.py")),ROOT/"tests/unit/test_gate11_intelligence.py"]
    return {"gate10_run_id":c["gate10_run_id"],"gate10_plan":m["plan"],"lab_config_sha256":config_hash(lab),"gate11_config_sha256":config_hash(c),"source_sha256":source11(),"verifier_sha256":config_hash({str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in verifier}),"config_sha256":event_digest(config.model_dump(mode="json")),"objects":{n:config_hash(o) for n,o in objects.items()}}
