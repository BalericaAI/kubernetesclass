#!/usr/bin/env python3
"""Read-only Kubernetes inventory plus authorized synthetic OPA API tests.

Mutating test requests target only the harmless gate04_canary path/package
and are expected to be rejected. Unexpected success stops testing.
"""
from __future__ import annotations
import argparse
import datetime as dt
import importlib.util
import json
import shutil
import subprocess
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from dataclasses import asdict
from gate04_common import *
from opa_credentials import read_token
spec=importlib.util.spec_from_file_location("gate04_render",Path(__file__).with_name("render.py"))
renderer=importlib.util.module_from_spec(spec); sys.modules[spec.name]=renderer; spec.loader.exec_module(renderer)
sys.path.insert(0,str(ROOT/"policies/release"))
from release_policy import load_release,run_opa
sys.path.pop(0)
sys.path.insert(0,str(ROOT/"tests/integration"))
import gate04_opa_probe as check_api
sys.path.pop(0)

def subset(actual,expected):
    """Compare required fields but tolerate Kubernetes API-added defaults."""
    if isinstance(expected,dict):
        return isinstance(actual,dict) and all(k in actual and subset(actual[k],v) for k,v in expected.items())
    if isinstance(expected,list):
        return isinstance(actual,list) and len(actual)==len(expected) and all(subset(a,e) for a,e in zip(actual,expected))
    return type(actual) is type(expected) and actual==expected

def safe_pod(actual,expected):
    # Explicitly reject security-relevant additions in addition to required values.
    if not subset(actual,expected) or any(actual.get(k) for k in ("hostNetwork","hostPID","hostIPC","initContainers","ephemeralContainers")):
        return False
    sec=actual.get("securityContext",{})
    if sec.get("runAsNonRoot") is not True or sec.get("runAsUser")!=65532 or sec.get("runAsGroup")!=65532:
        return False
    c=actual["containers"][0]; e=expected["containers"][0]; cs=c.get("securityContext",{})
    if cs.get("privileged",False) or cs.get("runAsUser",65532)!=65532 or cs.get("runAsGroup",65532)!=65532:
        return False
    if cs.get("capabilities",{}).get("add") or g1.get(cs,"seccompProfile","type",default="RuntimeDefault")!="RuntimeDefault":
        return False
    if c.get("lifecycle") or c.get("stdin") or c.get("tty") or cs.get("procMount","Default")!="Default": return False
    if c.get("command",[])!=e.get("command",[]) or c.get("args",[])!=e.get("args",[]) or c.get("env",[])!=e.get("env",[]) or c.get("envFrom"):
        return False
    if any(p.get("hostPort") or p.get("hostIP") for p in c.get("ports",[])): return False
    if any(set(x)-{"name","mountPath","readOnly","mountPropagation","recursiveReadOnly"} or x.get("mountPropagation") not in (None,"None")
           for x in c.get("volumeMounts",[])): return False
    for x,y in zip(actual["volumes"],expected["volumes"]):
        # Kubernetes may default optional:false; no other volume source.
        if set(x)!=set(y): return False
        for source in ("configMap","secret"):
            if source in x and (set(x[source])-set(y[source])-{"optional"} or x[source].get("optional") is True): return False
    return True

def object_uid(obj,expected):
    uid=g1.get(obj,"metadata","uid")
    if not g2.owned(obj,expected["metadata"]["labels"]) or not probe.canonical_uuid(uid):
        raise g1.CheckError("Live object ownership/UID mismatch")
    return uid

def expected_records(records,mode,run_id,revision):
    expected=check_api.cases(mode)
    if not isinstance(records,list) or len(records)>len(expected): return False,"Unexpected API test matrix shape"
    for record,case in zip(records,expected):
        name,_,_,_,_,status,kind=case
        if (not isinstance(record,dict) or set(record)!={"run_id","case_id","http_status","observed","revision"}
            or record["run_id"]!=run_id or record["case_id"]!=name or type(record["http_status"]) is not int
            or record["http_status"]!=status or record["observed"]!=kind
            or record["revision"]!=(revision if kind=="revision" else None)):
            actual=record.get("http_status") if isinstance(record,dict) else None
            status_text=str(actual) if type(actual) is int and 100<=actual<=599 else "unavailable"
            return False,f"Unexpected API status/result/revision for {name}: expected HTTP {status}, observed {status_text}"
    if len(records)!=len(expected): return False,"Incomplete API test matrix"
    return True,f"{len(records)} fixed HTTPS cases matched"

@contextmanager
def tunnel(v,name):
    local=v.gate_cfg["local_https_port"]
    args=["kubectl","--context",v.cfg["expected_context"],"-n",NS,"port-forward","--address","127.0.0.1","pod/"+name,f"{local}:{PORT}"]
    with tempfile.TemporaryDirectory() as work:
        path=Path(work)/"tunnel.log"
        with path.open("wb") as sink:
            p=subprocess.Popen(args,stdout=sink,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL)
            try:
                deadline=time.monotonic()+20; ready=False
                while time.monotonic()<deadline and p.poll() is None:
                    with path.open("rb") as source: raw=source.read(8192)
                    if f"Forwarding from 127.0.0.1:{local} ->".encode() in raw:
                        ready=True; break
                    time.sleep(.2)
                if not ready: raise g1.CheckError("Private per-Pod tunnel not established")
                yield
                if p.poll() is not None: raise g1.CheckError("Per-Pod tunnel terminated")
            finally:
                if p.poll() is None:
                    p.terminate()
                    try: p.wait(timeout=5)
                    except subprocess.TimeoutExpired: p.kill(); p.wait()

class Gate04(g1.Validator):
    def __init__(self,lab,p2,p3,cfg,phase,evidence,token_path,release_path,plan_path,baseline,opa_cli,allow_canary=False):
        super().__init__(lab,phase)
        self.p2=p2; self.p3=p3; self.gate_cfg=cfg; self.evidence=evidence
        self.token_path=token_path; self.release_path=release_path; self.plan_path=plan_path; self.baseline=baseline; self.opa_cli=opa_cli
        self.allow_canary=allow_canary
        self.accepted=None; self.release=None; self.raw=None; self.plan=None; self.token=None
        self.object_uids={}; self.replica_uids={}; self.endpoint_uids=[]; self.events=[]; self.probe_uid=None
    def prerequisite(self):
        self.accepted=prior(self.evidence,self.cfg,self.p2,self.p3,self.gate_cfg)
        self.ca=ca_path(self.gate_cfg).read_text(encoding="utf-8")
        self.token=read_token(self.token_path)
        self.release,self.raw=load_release(self.gate_cfg,self.token,self.release_path)
        self.objects=renderer.runtime_objects(self.cfg,self.gate_cfg,self.release,self.raw)
        return True,"Accepted Gate 01 and final Gate 03 evidence; CA, source, credential and release binding match"
    def local_policy(self):
        # Verify actual local CLI again, not just a marker file from the builder.
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)
            for n,val in self.raw.items(): (path/n).write_text(val,encoding="utf-8")
            run_opa(path,self.gate_cfg["opa_version"],self.opa_cli)
        return True,"Pinned local OPA v1 check --strict and Gate 04 Rego tests passed"
    def namespaces(self):
        for name in (NS,PROBE_NS):
            ok,_=self.namespace(name)
            if not ok or self.namespace_uids.get(name)!=self.accepted[name]: return False,"Namespace UID or ownership changed"
        return True,"Accepted policy and test namespaces remain unchanged"
    def exposure(self):
        # Scope: standard Services and Ingress objects. Other APIs need human review.
        svcs=self.kj("get","svc","-n",NS,"-o","json").get("items")
        ing=self.kj("get","ingress","-n",NS,"-o","json").get("items")
        if not isinstance(svcs,list) or not isinstance(ing,list): raise g1.CheckError("Service or Ingress inventory unavailable")
        expected=labels(self.cfg)
        for svc in svcs:
            sp=svc.get("spec",{}); selector=sp.get("selector",{})
            if g1.get(svc,"metadata","name")==SERVICE:
                if sp.get("type")!="ClusterIP" or sp.get("externalIPs") or sp.get("loadBalancerIP") or any(p.get("nodePort") for p in sp.get("ports",[])):
                    return False,"OPA service externally exposed"
            elif selector and all(expected.get(k)==v for k,v in selector.items()):
                return False,"Unexpected additional Service selects OPA Pods"
        for i in ing:
            sp=i.get("spec",{})
            backends=[sp.get("defaultBackend",{})]+[p.get("backend",{}) for r in sp.get("rules",[]) for p in g1.get(r,"http","paths",default=[])]
            if any(g1.get(b,"service","name")==SERVICE for b in backends):
                return False,"Unexpected Kubernetes Ingress targets runtime OPA"
        return True,"No ordinary Ingress or alternate matching Service observed; other exposure review required"
    def inventory(self):
        for obj in list(self.objects.values())+list(renderer.probe_objects(self.cfg,self.p2,self.release,self.ca,str(uuid.uuid4())).values()):
            m=obj["metadata"]
            if self.kt("get",obj["kind"].lower(),m["name"],"-n",m["namespace"],"--ignore-not-found","-o","name"):
                return False,"Expected absent Gate 04 object exists; reconcile ownership, do not adopt"
        return True,"Initial non-secret resource names unoccupied; Secret creation collision checked separately"
    def live_runtime(self):
        live={}
        for obj in self.objects.values():
            m=obj["metadata"]; kind=obj["kind"].lower()
            actual=self.kj("get",kind,m["name"],"-n",NS,"-o","json")
            self.object_uids[kind]=object_uid(actual,obj)
            live[kind]=actual
        sa,cm,d,svc=(live[n] for n in ("serviceaccount","configmap","deployment","service"))
        if sa.get("automountServiceAccountToken") is not False: return False,"OPA service account token automount enabled"
        if cm.get("immutable") is not True or cm.get("data")!=self.raw or cm.get("binaryData") or g1.get(cm,"metadata","annotations","daneel.lab/policy-revision")!=self.release["revision"]:
            return False,"Live immutable ConfigMap does not match full reviewed release"
        expected=self.objects["opa-deployment.yaml"]["spec"]; sp=d.get("spec",{}); status=d.get("status",{})
        if (sp.get("replicas")!=REPLICAS or sp.get("selector")!=expected["selector"] or sp.get("strategy",{}).get("type")!="Recreate"
            or not subset(g1.get(sp,"template","metadata",default={}),expected["template"]["metadata"])
            or not safe_pod(g1.get(sp,"template","spec",default={}),expected["template"]["spec"])
            or status.get("observedGeneration",0)<g1.get(d,"metadata","generation",default=1)
            or any(status.get(k,0)!=REPLICAS for k in ("replicas","updatedReplicas","readyReplicas","availableReplicas"))):
            return False,"Deployment revision/replicas/security/readiness differ from contract"
        esp=self.objects["opa-runtime-service.yaml"]["spec"]; s=svc.get("spec",{})
        if not subset(s,esp) or s.get("clusterIP") in ("",None,"None") or s.get("externalIPs") or s.get("loadBalancerIP") or any(p.get("nodePort") for p in s.get("ports",[])):
            return False,"Service selector/HTTPS port/type differs"
        return True,"Immutable release, hardened two-replica deployment and private ClusterIP match"
    def ready_replicas(self):
        expected=self.objects["opa-deployment.yaml"]["spec"]["template"]
        selector=",".join(f"{k}={v}" for k,v in labels(self.cfg).items())
        items=self.kj("get","pods","-n",NS,"-l",selector,"-o","json").get("items")
        if not isinstance(items,list) or len(items)!=REPLICAS: return False,"Expected exactly two current Pods, no concurrent rollout"
        seen={}
        for pod in items:
            m=pod.get("metadata",{}); uid=m.get("uid"); name=m.get("name")
            if (not g2.owned(pod,labels(self.cfg)) or not probe.canonical_uuid(uid) or not g1.NAME_PATTERN.fullmatch(name or "")
                or g1.get(m,"annotations","daneel.lab/policy-revision")!=self.release["revision"]
                or not safe_pod(pod.get("spec",{}),expected["spec"]) or g1.get(pod,"status","phase")!="Running"
                or not any(c.get("type")=="Ready" and c.get("status")=="True" for c in g1.get(pod,"status","conditions",default=[]))):
                return False,"Pod not Ready or image, release, identity, or security mismatch"
            owners=[r for r in m.get("ownerReferences",[]) if r.get("kind")=="ReplicaSet" and r.get("controller") is True]
            if len(owners)!=1: return False,"Expected single ReplicaSet controller"
            rs=self.kj("get","replicaset",owners[0]["name"],"-n",NS,"-o","json")
            if g1.get(rs,"metadata","uid")!=owners[0]["uid"] or not any(r.get("kind")=="Deployment" and r.get("controller") is True and r.get("uid")==self.object_uids["deployment"] for r in g1.get(rs,"metadata","ownerReferences",default=[])):
                return False,"Pod not controlled by approved Deployment UID"
            seen[name]=uid
        if len(seen)!=REPLICAS or len(set(seen.values()))!=REPLICAS: return False,"Non-distinct replica UIDs"
        sl=self.kj("get","endpointslices.discovery.k8s.io","-n",NS,"-l",f"kubernetes.io/service-name={SERVICE}","-o","json").get("items")
        if not isinstance(sl,list): raise g1.CheckError("EndpointSlice inventory missing")
        targets=set()
        for slice_ in sl:
            for ep in slice_.get("endpoints",[]):
                if g1.get(ep,"conditions","ready") is not True or g1.get(ep,"conditions","terminating") is True: continue
                ref=ep.get("targetRef",{})
                if (ref.get("kind")!="Pod" or ref.get("namespace",NS)!=NS or ref.get("name") not in seen
                    or ref.get("uid")!=seen[ref["name"]] or not ep.get("addresses")
                    or not any(p.get("name")=="https" and p.get("port")==PORT and p.get("protocol","TCP")=="TCP" for p in slice_.get("ports",[]))):
                    return False,"Unexpected ready endpoint or target port"
                targets.add(ref["uid"])
        if targets!=set(seen.values()): return False,"Ready Service endpoint UID set differs from replicas"
        self.replica_uids=seen; self.endpoint_uids=sorted(targets)
        return True,"Both independent Ready Pod/owner UIDs are the exact ready Service endpoints"
    def service_probe(self):
        self.plan=renderer.load_plan(self.plan_path,self.cfg,self.gate_cfg,self.release)
        expected=renderer.probe_objects(self.cfg,self.p2,self.release,self.ca,self.plan["probe_run_id"])
        sa=self.kj("get","serviceaccount",PROBE,"-n",PROBE_NS,"-o","json")
        self.object_uids["probe-serviceaccount"]=object_uid(sa,expected["gate04-opa-probe-sa.yaml"])
        if sa.get("automountServiceAccountToken") is not False: return False,"Probe service account token automount enabled"
        p=self.kj("get","pod",PROBE,"-n",PROBE_NS,"-o","json"); exp=expected["gate04-opa-probe.yaml"]
        self.probe_uid=object_uid(p,exp)
        if not safe_pod(p.get("spec",{}),exp["spec"]) or g1.get(p,"status","phase")!="Succeeded": return False,"Unexpected probe spec/state; inspect owned logs safely"
        statuses=g1.get(p,"status","containerStatuses",default=[])
        if len(statuses)!=1 or statuses[0].get("name")!="probe" or statuses[0].get("restartCount",0)!=0 or g1.get(statuses[0],"state","terminated","exitCode")!=0:
            return False,"Probe missing successful completion"
        finished=dt.datetime.fromisoformat(g1.get(statuses[0],"state","terminated","finishedAt").replace("Z","+00:00"))
        age=(dt.datetime.now(dt.timezone.utc)-finished).total_seconds()
        if age < -60 or age>self.gate_cfg["maximum_probe_age_minutes"]*60: return False,"Service probe is stale"
        raw=self.kt("logs",PROBE,"-n",PROBE_NS,"-c","probe","--limit-bytes=32768")
        if len(raw.encode())>=32000: raise g1.CheckError("Probe log truncated")
        records=[json.loads(line) for line in raw.splitlines()]
        ok,msg=expected_records(records,"service",self.plan["probe_run_id"],self.release["revision"])
        if not ok: return ok,msg
        self.events.extend(dict(x,target="service",pod_uid=self.probe_uid) for x in records)
        return True,"6 fresh in-cluster Service DNS/TLS/decision/API denial cases"
    def replica_tests(self):
        if not self.allow_canary:
            raise g1.CheckError("Explicit instructor approval flag required for isolated canary write-denial tests")
        snapshot=dict(self.replica_uids)
        for name,uid in sorted(snapshot.items()):
            run_id=str(uuid.uuid4())
            with tunnel(self,name):
                records=check_api.run(service_host(self.cfg),self.gate_cfg["local_https_port"],self.ca,self.token,
                                      self.release["revision"],"replica",run_id,tunnel=True)
            if g1.get(self.kj("get","pod",name,"-n",NS,"-o","json"),"metadata","uid")!=uid:
                raise g1.CheckError("Replica replaced during test")
            ok,msg=expected_records(records,"replica",run_id,self.release["revision"])
            if not ok:
                return False,"Replica "+name+": "+msg+"; if unexpected canary write, stop and recover from reviewed release"
            self.events.extend(dict(x,target="replica",pod_uid=uid) for x in records)
        return True,"102 HTTPS cases across two individually addressed replicas; both exact revisions and default deny"
    def stable(self):
        original=dict(self.replica_uids); objects=dict(self.object_uids); old_probe=self.probe_uid
        ok,_=self.live_runtime()
        if not ok or any(self.object_uids.get(k)!=v for k,v in objects.items()): return False,"Runtime objects changed during test"
        ok,_=self.ready_replicas()
        if not ok or self.replica_uids!=original: return False,"Ready endpoints/replicas changed during test"
        p=self.kj("get","pod",PROBE,"-n",PROBE_NS,"-o","json")
        return g1.get(p,"metadata","uid")==old_probe,"Runtime objects, ready endpoints and completed probe UID stable"
    def recovery(self):
        if not self.baseline: raise g1.CheckError("Final requires passing verify run ID")
        b=verify_run(self.evidence,self.baseline,G4_FILES,VERIFY_IDS)
        if (b.get("gate")!="04" or b.get("phase")!="verify" or b.get("lab_id")!=self.cfg["lab_id"]
            or b.get("gate03_run_id")!=self.gate_cfg["gate03_run_id"] or b.get("lab_config_sha256")!=config_hash(self.cfg)
            or b.get("gate04_config_sha256")!=config_hash(self.gate_cfg) or b.get("policy_revision")!=self.release["revision"]
            or b.get("object_uids")!=self.object_uids):
            return False,"Baseline does not match reviewed release, configuration and persistent objects"
        old=b.get("replica_uids",{})
        if not isinstance(old,dict) or len(old)!=REPLICAS or any(not probe.canonical_uuid(x) for x in old.values()):
            raise g1.CheckError("Baseline replica UID evidence missing")
        oldset=set(old.values()); newset=set(self.replica_uids.values())
        ok=(len(oldset-newset)==1 and len(newset-oldset)==1 and len(newset&oldset)==1
            and probe.canonical_uuid(b.get("probe_pod_uid")) and b["probe_pod_uid"]!=self.probe_uid
            and probe.canonical_uuid(b.get("probe_run_id")) and b["probe_run_id"]!=self.plan["probe_run_id"])
        return ok,"One replica recreated; other UID unchanged, same release, fresh Service probe" if ok else "Expected exactly one replaced replica and new probe; repeat approved baseline if changed"
    def run(self):
        checks=[
            ("G04-01","Accepted Gate 03 and release","TM-014 TM-015",self.prerequisite),
            ("G04-02","Required CLIs","TM-031",lambda:(all(shutil.which(x) for x in ("kubectl","gcloud",self.opa_cli)),"CLI availability")),
            ("G04-03","OPA local check and tests","TM-013 TM-015",self.local_policy),
            ("G04-04","Approved context","TM-031",self.context_matches),
            ("G04-05","Approved HTTPS API endpoint","TM-031",self.local_endpoint),
            ("G04-06","Approved GCP project","TM-031",self.gcp_project),
            ("G04-07","Approved GKE identity","TM-031",lambda:self.cloud_identity(self.gke())),
            ("G04-08","Kube-system UID","TM-031",self.kube_identity),
            ("G04-09","Kubernetes version","TM-026",self.version),
            ("G04-10","Namespace ownership/UID","TM-006 TM-031",self.namespaces),
            ("G04-11","Observed Service/Ingress exposure","TM-003 TM-012",self.exposure)]
        for ident,title,threats,fn in checks:
            if not self.check(ident,title,threats,fn): return
        if self.phase=="preflight":
            self.check("G04-12","Initial object inventory","TM-031",self.inventory)
            self.add("G04-M01","Manual review","TM-003 TM-012 TM-026","REVIEW","Review image, TLS chain, K8s Secret/RBAC, alternate routes, permissions, private scope.",False)
            return
        for ident,title,threats,fn in [
            ("G04-13","Live release and workload","TM-014 TM-015 TM-026",self.live_runtime),
            ("G04-14","Two replica and EndpointSlice IDs","TM-011 TM-014",self.ready_replicas),
            ("G04-15","Service DNS/TLS/decision proof","TM-003 TM-012 TM-014",self.service_probe),
            ("G04-16","Per-replica decision, API access, revision","TM-010 TM-012 TM-014",self.replica_tests),
            ("G04-17","Stable resources during test","TM-014 TM-031",self.stable)]:
            if not self.check(ident,title,threats,fn): return
        if self.phase=="final":
            self.check("G04-18","Controlled replica replacement","TM-011 TM-014",self.recovery)
        else: self.add("G04-18","Recovery","TM-011","DEFERRED","Final requires approved controlled single-Pod replacement.",False)
        self.add("G04-M01","Human acceptance","TM-003 TM-012 TM-026","REVIEW","Review image, TLS, alternate exposure/RBAC, recovery, cleanup and SpeechOPS.",False)
        self.add("G04-M02","PEP enforcement and network isolation","TM-004 TM-005 TM-010","DEFERRED","OPA decisions are not yet on the gateway operation request path.",False)

VERIFY_IDS={f"G04-{n:02}" for n in range(1,12)}|{f"G04-{n:02}" for n in range(13,18)}
def report(v):
    run_id=f"gate04-{v.cfg['lab_id']}-{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"
    out=v.evidence/run_id; out.mkdir(parents=True,exist_ok=False)
    rs=[asdict(r) for r in v.results]; mandatory=[x for x in rs if x["mandatory"]]
    status="FAIL" if any(r["status"]=="FAIL" for r in mandatory) else "INCONCLUSIVE" if not mandatory or any(r["status"]!="PASS" for r in mandatory) else "PASS"
    meta={"run_id":run_id,"gate":"04","phase":v.phase,"jira_epic":"KONG-5","lab_id":v.cfg["lab_id"],"timestamp":g1.utc(),
          "gate03_run_id":v.gate_cfg["gate03_run_id"],"lab_config_sha256":config_hash(v.cfg),
          "gate04_config_sha256":config_hash(v.gate_cfg),"object_uids":v.object_uids,"namespace_uids":v.namespace_uids,
          "opa_image":v.gate_cfg["opa_image"],"opa_version":v.gate_cfg["opa_version"],"policy_revision":v.release["revision"] if v.release else None,
          "replica_uids":v.replica_uids,"ready_endpoint_uids":v.endpoint_uids,"probe_run_id":v.plan["probe_run_id"] if v.plan else None,
          "probe_pod_uid":v.probe_uid,"baseline_run":v.baseline,"api_cases":len(v.events),"manual_signoff_required":True,
          "validator_sha256":sha(Path(__file__).read_bytes())}
    (out/"run-metadata.json").write_text(json.dumps(meta,indent=2)+"\n")
    (out/"gate-results.json").write_text(json.dumps({"status":status,"checks":rs,"manual_signoff_required":True},indent=2)+"\n")
    (out/"gate-report.md").write_text("# Gate 04 validation\n\nRun: "+run_id+"\n\nPhase: "+v.phase+"\n\nAutomated status: **"+status+"**\n\nHuman acceptance required; OPA is not yet in the operation path.\n\n|Check|Status|Detail|\n|---|---|---|\n"+"\n".join(f"|{r['check_id']}|{r['status']}|{r['detail']}|" for r in rs)+"\n")
    (out/"sanitized-events.jsonl").write_text("".join(json.dumps(x,separators=(",",":"))+"\n" for x in v.events))
    suite=ET.Element("testsuite",name="gate04",tests=str(len(rs)),failures=str(sum(x["status"]=="FAIL" for x in rs)),errors=str(sum(x["status"]=="INCONCLUSIVE" for x in rs)),skipped=str(sum(x["status"] in {"REVIEW","DEFERRED"} for x in rs)))
    for r in rs:
        elem=ET.SubElement(suite,"testcase",name=r["check_id"],classname="gate04")
        if r["status"]!="PASS": ET.SubElement(elem,{"FAIL":"failure","INCONCLUSIVE":"error","REVIEW":"skipped","DEFERRED":"skipped"}[r["status"]],message=r["detail"])
    ET.ElementTree(suite).write(out/"junit.xml",encoding="utf-8",xml_declaration=True)
    (out/"sha256-manifest.txt").write_text("".join(f"{sha((out/n).read_bytes())}  {n}\n" for n in sorted(G4_FILES)))
    print(f"\nAutomated {v.phase}: {status}; human acceptance required.\nEvidence: {out}")
    return {"PASS":0,"FAIL":1,"INCONCLUSIVE":2}[status]
def main():
    p=argparse.ArgumentParser(description=__doc__); cli_args(p)
    p.add_argument("--phase",choices=("preflight","verify","final"),required=True)
    p.add_argument("--release",type=Path,default=ROOT/"build/gate04/release")
    p.add_argument("--plan",type=Path,default=ROOT/"build/gate04/manifests/plan.json")
    p.add_argument("--baseline-run"); p.add_argument("--opa-cli",default="opa")
    p.add_argument("--approved-canary-tests",action="store_true",help="Instructor-approved disposable lab only: attempt fixed harmless canary writes expected to be rejected")
    a=p.parse_args()
    try: lab,p2,p3,cfg=read_cli(a)
    except (OSError,ValueError,TypeError,g1.ConfigError): print("Invalid reviewed config",file=sys.stderr); return 2
    v=Gate04(lab,p2,p3,cfg,a.phase,a.evidence_dir,a.token,a.release,a.plan,a.baseline_run,a.opa_cli,a.approved_canary_tests)
    try: v.run()
    except (OSError,ValueError,TypeError,KeyError,AttributeError,g1.CheckError):
        v.add("G04-ERR","Validation error","TM-031","INCONCLUSIVE","Validation failed safely; diagnose without exposing secrets.")
    try: return report(v)
    except OSError: print("Evidence write failed",file=sys.stderr); return 2
if __name__=="__main__": sys.exit(main())
