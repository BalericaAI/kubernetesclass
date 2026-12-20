#!/usr/bin/env python3
"""Gate 03: guarded read-only configuration checks and fresh TLS synthetic tests.

No Secret read, no API key logging, no persistent Kubernetes writes.
The probe executes only fixed synthetic endpoints through a temporary localhost tunnel.
"""
from __future__ import annotations
import argparse
import datetime as dt
import json
import shutil
import subprocess
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from dataclasses import asdict
from gate03_common import *
from credentials import read_key
sys.path.insert(0,str(ROOT/"tests/integration"))
import gate03_edge_probe as edge
sys.path.pop(0)

def check_observation(obj,trace,user):
    keys={"trace_id","username","username_count","consumer_id","consumer_id_count","apikey_present","anonymous_present","credential_identifier_present","forged_credential_identifier_present"}
    return (isinstance(obj,dict) and set(obj)==keys and obj["trace_id"]==trace and obj["username"]==user
        and type(obj["username_count"]) is int and obj["username_count"]==1
        and type(obj["consumer_id_count"]) is int and obj["consumer_id_count"]==1
        and probe.canonical_uuid(obj["consumer_id"]) and obj["apikey_present"] is False
        and obj["anonymous_present"] is False and obj["credential_identifier_present"] is True
        and obj["forged_credential_identifier_present"] is False)

def validate_records(records,rotated,backend_uids):
    expected=edge.cases(rotated)
    if len(records)!=len(expected): raise g1.CheckError("Incomplete edge case matrix")
    ids={}; traces=set(); receipts=[]; observations=[]; negative=set(); clean=[]
    for expected_case,record in zip(expected,records):
        name,_,_,user,wanted,resource,op,_=expected_case
        ident,trace,status,obj=record
        if ident!=name or not probe.canonical_uuid(trace) or trace in traces:
            raise g1.CheckError("Unexpected or repeated probe trace/case")
        traces.add(trace)
        if status is None: raise g1.CheckError("TLS/HTTP transport or response parsing failed")
        if status!=wanted: return False, f"Unexpected HTTP status for {name}: expected {wanted}, got {status}",[],[],{},set(),[]
        if wanted==401:
            negative.add(trace)
        elif resource=="identity":
            if not check_observation(obj,trace,user):
                return False,f"Upstream identity/credential concealment failed for {name}",[],[],{},set(),[]
            if user in ids and ids[user]!=obj["consumer_id"]:
                return False,"Consumer ID changed during probe",[],[],{},set(),[]
            ids[user]=obj["consumer_id"]; observations.append(obj)
        else:
            if not probe.valid_receipt(obj,resource,op,trace) or obj["backend_instance"]!=backend_uids[resource]:
                return False,f"Backend receipt invalid for {name}",[],[],{},set(),[]
            receipts.append(obj)
        clean.append({"case_id":ident,"trace_id":trace,"http_status":status,"resource":resource,
                      "consumer":user,"event_type":"edge_case"})
    if len(ids)!=3 or len(set(ids.values()))!=3 or len({x["event_id"] for x in receipts})!=len(receipts):
        return False,"Consumer identities or execution IDs are not distinct",[],[],{},set(),[]
    return True,f"{len(clean)} expected HTTP cases, 30 synthetic operations and six observed identities",receipts,observations,ids,negative,clean

def independent_match(receipts,observations,negative,logs,backend_uids):
    events=[]
    for resource,raw in logs.items():
        for line in raw.splitlines():
            if not line.startswith("{"): continue
            try: obj=json.loads(line)
            except ValueError: raise g1.CheckError("Malformed independent event") from None
            if resource=="identity":
                # Preserve no untrusted arbitrary values; compare only known matching observation.
                if not isinstance(obj,dict) or "trace_id" not in obj: raise g1.CheckError("Malformed observer log")
            elif (not isinstance(obj,dict) or not probe.valid_receipt(obj,resource,obj.get("operation"),obj.get("trace_id"))
                or obj["backend_instance"]!=backend_uids[resource]):
                raise g1.CheckError("Unexpected backend log contract or instance")
            events.append((resource,obj))
    for r in receipts:
        matches=[(kind,e) for kind,e in events if e.get("trace_id")==r["trace_id"]]
        if matches!=[(r["resource"],r)]: return False,"Missing, duplicate or mismatched backend receipt"
    for r in observations:
        matches=[(kind,e) for kind,e in events if e.get("trace_id")==r["trace_id"]]
        if matches!=[("identity",r)]: return False,"Missing, duplicate or mismatched identity observation"
    if any(obj.get("trace_id") in negative for _,obj in events):
        return False,"Rejected trace reached a monitored upstream"
    return True,"30 exact backend receipts, six exact observer events; no matching rejected trace in bounded logs"

@contextmanager
def port_forward(validator):
    cfg=validator.gate_cfg; kong=validator.cfg["kong"]
    port=cfg["local_https_port"]
    args=["kubectl","--context",validator.cfg["expected_context"],"-n",kong["namespace"],
          "port-forward","--address","127.0.0.1","pod/"+validator.proxy_name,f"{port}:{validator.proxy_port}"]
    # No shell, secrets, or raw process output in evidence.
    with tempfile.TemporaryDirectory() as work:
        path=Path(work)/"tunnel.log"
        with path.open("wb") as sink:
            p=subprocess.Popen(args,stdout=sink,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL)
            try:
                deadline=time.monotonic()+20
                ready=False
                while time.monotonic()<deadline and p.poll() is None:
                    with path.open("rb") as source: raw=source.read(8192)
                    if f"Forwarding from 127.0.0.1:{port} ->".encode() in raw:
                        ready=True; break
                    time.sleep(.2)
                if not ready: raise g1.CheckError("Local private port-forward not established; inspect port and permissions")
                yield
                if p.poll() is not None: raise g1.CheckError("Port-forward terminated during test")
            finally:
                if p.poll() is None:
                    p.terminate()
                    try: p.wait(timeout=5)
                    except subprocess.TimeoutExpired: p.kill(); p.wait()

class Gate03(g2.Gate02):
    def __init__(self,lab,previous,cfg,phase,evidence,folder,baseline):
        super().__init__(lab,previous,phase,evidence,None,None)
        self.previous=previous
        self.gate_cfg=cfg
        self.folder=folder
        self.baseline=baseline
        self.accepted=None
        self.events=[]
        self.object_uids={}
        self.consumer_ids={}
        self.proxy_uid=None
        self.observer_uid=None
    def prior(self):
        self.accepted=prerequisite(self.evidence,self.cfg,self.previous,self.gate_cfg)
        ca_path(self.gate_cfg)
        return True,"Gate 02 final evidence, hashes, configuration and CA match; human signoff separately required"
    def namespace_identity(self,name):
        ok,_=self.namespace(name)
        return ok and self.namespace_uids.get(name)==self.accepted["namespace_uids"][name],"Accepted namespace identity must match"
    def internal_proxy(self):
        k=self.cfg["kong"]
        svc=self.kj("get","service",k["service"],"-n",k["namespace"],"-o","json")
        spec=svc.get("spec",{})
        if spec.get("type")!="ClusterIP" or spec.get("externalIPs") or spec.get("loadBalancerIP") or any(p.get("nodePort") for p in spec.get("ports",[])):
            return False,"Kong proxy must remain ClusterIP-only with no externalIPs or node ports"
        ok,_=self.service(k["namespace"],k["service"],"kong")
        if not ok: return False,"Approved HTTPS service or ready endpoints not found"
        sl=self.kj("get","endpointslices.discovery.k8s.io","-n",k["namespace"],"-l",f"kubernetes.io/service-name={k['service']}","-o","json")
        svc_ports=[p for p in spec.get("ports",[]) if p.get("port")==k["https_service_port"] and p.get("protocol","TCP")=="TCP"]
        if len(svc_ports)!=1: return False,"Ambiguous approved HTTPS service port"
        pname=svc_ports[0].get("name") or ""
        targets=set()
        for slice_ in sl.get("items",[]):
            for e in slice_.get("endpoints",[]):
                if g1.get(e,"conditions","ready") is not True or g1.get(e,"conditions","terminating") is True: continue
                ref=e.get("targetRef",{})
                ports=[p.get("port") for p in slice_.get("ports",[]) if (p.get("name") or "")==pname and p.get("protocol","TCP")=="TCP"]
                if (ref.get("kind")!="Pod" or ref.get("namespace",k["namespace"])!=k["namespace"]
                    or not probe.canonical_uuid(ref.get("uid")) or not g1.NAME_PATTERN.fullmatch(ref.get("name") or "")
                    or len(ports)!=1 or type(ports[0]) is not int or not 1<=ports[0]<=65535):
                    return False,"Ready endpoint lacks an unambiguous HTTPS Pod target"
                targets.add((ref["uid"],ref["name"],ports[0]))
        if len(targets)!=1:
            return False,"This introductory proof requires one ready gateway Pod; do not scale Project 8 to force a pass"
        self.proxy_uid,self.proxy_name,self.proxy_port=next(iter(targets))
        pod=self.kj("get","pod",self.proxy_name,"-n",k["namespace"],"-o","json")
        if (g1.get(pod,"metadata","uid")!=self.proxy_uid or g1.get(pod,"metadata","deletionTimestamp")
            or g1.get(pod,"status","phase")!="Running"
            or not any(c.get("type")=="Ready" and c.get("status")=="True" for c in g1.get(pod,"status","conditions",default=[]))):
            return False,"Ready endpoint Pod identity changed"
        ic=self.kj("get","ingressclass",self.gate_cfg["ingress_class"],"-o","json")
        if g1.get(ic,"spec","controller")!="ingress-controllers.konghq.com/kong":
            return False,"Approved Kong IngressClass controller mismatch"
        return True,"Internal HTTPS Kong Service, one ready proxy instance and Kong IngressClass"
    def inventory(self):
        # Existing consumers have globally meaningful usernames within this gateway.
        # Do not print any full objects or secret data.
        cs=self.kj("get","kongconsumers.configuration.konghq.com","-A","-o","json").get("items",[])
        current={("security-testing","gate03-"+u) for u in CONSUMERS}
        if any(c.get("username") in CONSUMERS and (g1.get(c,"metadata","namespace"),g1.get(c,"metadata","name")) not in current for c in cs):
            return False,"Existing consumer username conflicts with this lab"
        ing=self.kj("get","ingress","-A","-o","json").get("items",[])
        allowed={(ns,"gate03-"+ns) for ns in TARGETS}
        for i in ing:
            if (g1.get(i,"metadata","namespace"),g1.get(i,"metadata","name")) in allowed: continue
            for rule in g1.get(i,"spec","rules",default=[]):
                h=rule.get("host","")
                if h==self.gate_cfg["hostname"] or (h.startswith("*.") and self.gate_cfg["hostname"].endswith(h[1:])):
                    return False,"Conflicting host or wildcard Ingress; obtain independent route review"
        if self.phase=="preflight":
            for obj in all_objects(self.cfg,self.previous,self.gate_cfg):
                kind,ns,name=object_id(obj)
                if self.kt("get",kind,name,"-n",ns,"--ignore-not-found","-o","name"):
                    return False,"Gate 03 object name already exists; reconcile ownership before any writes"
        return True,"No conflicting consumer username or explicit host; human review other route types/catchall/admin exposure"
    def live_backends(self):
        # Gate 02 contract reused; its checker takes a different config.
        saved=self.gate_cfg
        self.gate_cfg=self.previous
        try:
            for r in probe.PORTS:
                ok,_=self.live_backend(r)
                if not ok or self.deployment_uids.get(r)!=self.accepted["deployment_uids"][r]:
                    return False,"Backend contract or original Deployment identity mismatch"
        finally: self.gate_cfg=saved
        return True,"Both approved hardened Deployments and ready internal endpoints match"
    def live_objects(self):
        rotated=self.phase=="final"
        for obj in all_objects(self.cfg,self.previous,self.gate_cfg,rotated):
            kind,ns,name=object_id(obj)
            actual=self.kj("get",kind,name,"-n",ns,"-o","json")
            expected_labels=obj["metadata"]["labels"]
            if not g2.owned(actual,expected_labels):
                return False,f"Ownership mismatch: {kind}/{name}"
            uid=g1.get(actual,"metadata","uid")
            if not probe.canonical_uuid(uid): return False,"Object UID missing"
            self.object_uids[ns+"/"+kind+"/"+name]=uid
            anns=obj["metadata"].get("annotations",{})
            actual_anns=g1.get(actual,"metadata","annotations",default={})
            if any(actual_anns.get(k)!=v for k,v in anns.items()): return False,f"Annotation mismatch: {kind}/{name}"
            if kind=="kongplugin":
                if actual.get("plugin")!="key-auth" or actual.get("config")!=obj["config"] or actual.get("configFrom") or actual.get("configPatches") or actual.get("disabled") is True or actual.get("ordering") or actual.get("ordered") or g1.get(actual,"metadata","labels","global")=="true":
                    return False,"Key-auth config must be exact, header-only, hidden credential, no anonymous fallback"
            elif kind=="kongconsumer":
                if actual.get("username")!=obj["username"] or actual.get("credentials")!=obj["credentials"] or actual.get("custom_id"):
                    return False,"Consumer username or exact active Secret reference mismatch"
            elif kind=="ingress":
                if actual.get("spec")!=obj["spec"]: return False,"Ingress host/path/backend/class must match exact contract"
                if any(k.startswith("konghq.com/") and k not in anns for k in actual_anns) or actual_anns.get("kubernetes.io/ingress.class",self.gate_cfg["ingress_class"])!=self.gate_cfg["ingress_class"]:
                    return False,"Unexpected Kong Ingress annotation"
            elif kind=="serviceaccount":
                if actual.get("automountServiceAccountToken") is not False: return False,"Observer token automount not disabled"
            elif kind=="service":
                sp=actual.get("spec",{}); exp=obj["spec"]
                if (sp.get("type")!="ClusterIP" or sp.get("externalIPs") or sp.get("loadBalancerIP") or sp.get("selector")!=exp["selector"]
                    or sp.get("ports")!=exp["ports"]): return False,"Observer Service differs"
            elif kind=="pod":
                sp=actual.get("spec",{}); c=sp.get("containers",[])
                if (len(c)!=1 or not g2.safe_spec(sp,c[0]) or sp.get("serviceAccountName")!=OBSERVER
                    or sp.get("restartPolicy")!="Never" or c[0].get("image")!=self.previous["kingdoms_image"] or c[0].get("name")!="observer"
                    or c[0].get("command")!=obj["spec"]["containers"][0]["command"] or c[0].get("args")
                    or c[0].get("env") or g1.get(actual,"status","phase")!="Running"
                    or not any(x.get("type")=="Ready" and x.get("status")=="True" for x in g1.get(actual,"status","conditions",default=[]))):
                    return False,"Observer Pod code/identity/hardening/readiness differs"
                self.observer_uid=uid
        return True,"Exact owned route, plugin, consumer references and observer configuration"
    def compare_baseline(self):
        if not self.baseline: raise g1.CheckError("Final requires passing pre-rotation verify run")
        required={f"G03-{n:02}" for n in range(1,14)} | {"G03-15","G03-16","G03-17"}
        b=verify_run(self.evidence,self.baseline,G3_FILES,required)
        if (b.get("gate")!="03" or b.get("phase")!="verify" or b.get("lab_id")!=self.cfg["lab_id"]
            or b.get("gate02_run_id")!=self.gate_cfg["gate02_run_id"]
            or b.get("lab_config_sha256")!=config_hash(self.cfg)
            or b.get("gate03_config_sha256")!=config_hash(self.gate_cfg)
            or b.get("object_uids")!=self.object_uids
            or b.get("proxy_uid")!=self.proxy_uid):
            return False,"Baseline not bound to same lab/config/objects and tested gateway"
        prior_ids=b.get("consumer_ids")
        if (not isinstance(prior_ids,dict) or set(prior_ids)!=set(CONSUMERS)
            or any(not probe.canonical_uuid(x) for x in prior_ids.values()) or len(set(prior_ids.values()))!=3):
            raise g1.CheckError("Baseline consumer identity evidence missing")
        self.baseline_consumer_ids=prior_ids
        return True,"Passing same-environment pre-rotation baseline retained"
    def edge_test(self):
        rotated=self.phase=="final"
        keys={u:read_key(self.folder/(credential_name(u,rotated)+".json")) for u in CONSUMERS}
        old=read_key(self.folder/(credential_name("chewbacca")+".json")) if rotated else None
        if len(set(keys.values()))!=3 or (rotated and old in keys.values()):
            return False,"Credentials must be distinct; rotation must change key"
        with port_forward(self):
            records=edge.run(self.gate_cfg["hostname"],self.gate_cfg["local_https_port"],ca_path(self.gate_cfg),keys,old,rotated)
        ok,msg,receipts,observations,ids,negative,clean=validate_records(records,rotated,{r:b["uid"] for r,b in self.backends.items()})
        if ok and rotated and ids!=getattr(self,"baseline_consumer_ids",None):
            return False,"Actual Consumer IDs changed; controlled key rotation must preserve identity"
        if ok:
            self.candidates=(receipts,observations,negative,clean); self.consumer_ids=ids
        return ok,msg
    def proof(self):
        if not hasattr(self,"candidates"): raise g1.CheckError("Successful edge test absent")
        receipts,observations,negative,clean=self.candidates
        logs={}
        resources={r:(b["name"],"kingdoms",b["uid"],r) for r,b in self.backends.items()}
        resources["identity"]=(OBSERVER,"observer",self.observer_uid,"security-testing")
        for r,(name,container,uid,ns) in resources.items():
            raw=self.kt("logs",name,"-n",ns,"-c",container,"--limit-bytes=262144")
            if len(raw.encode())>=260000: raise g1.CheckError("Independent log window may be truncated")
            if g1.get(self.kj("get","pod",name,"-n",ns,"-o","json"),"metadata","uid")!=uid:
                raise g1.CheckError("Pod replaced during collection")
            logs[r]=raw
        ok,msg=independent_match(receipts,observations,negative,logs,{r:b["uid"] for r,b in self.backends.items()})
        if ok:
            # Only verified schema-whitelisted successful events and known case records.
            self.events=clean+receipts+[dict(r,event_type="identity_observation") for r in observations]
        return ok,msg
    def run(self):
        checks=[
            ("G03-01","Prerequisite and CA",self.prior),
            ("G03-02","Required CLIs",lambda:(all(shutil.which(x) for x in ("kubectl","gcloud")),"CLI availability")),
            ("G03-03","Approved context",self.context_matches),
            ("G03-04","Approved API TLS endpoint",self.local_endpoint),
            ("G03-05","Approved GCP project",self.gcp_project),
            ("G03-06","GKE identity",lambda:self.cloud_identity(self.gke())),
            ("G03-07","Cluster UID",self.kube_identity),
            ("G03-08","Kubernetes version",self.version),
            ("G03-09","Namespaces",lambda:(all(self.namespace_identity(n)[0] for n in TARGETS),"Three accepted namespace UIDs")),
            ("G03-10","Kong private proxy and ingress class",self.internal_proxy),
            ("G03-11","No explicit host/consumer conflict",self.inventory),
            ("G03-12","Live Gate 02 backends",self.live_backends)]
        for ident,title,fn in checks:
            if not self.check(ident,title,"TM-031",fn): return
        if self.phase=="preflight":
            self.add("G03-M01","Human review","TM-004 TM-007","REVIEW","Approve TLS, watched namespaces, Kong versions, route overlap, isolated gateway and permissions.",False)
            return
        if not self.check("G03-13","Exact live authentication objects","TM-001 TM-002 TM-003",self.live_objects): return
        if self.phase=="final" and not self.check("G03-14","Pre-rotation baseline","TM-001",self.compare_baseline): return
        if not self.check("G03-15","HTTPS authentication / spoof / gap cases","TM-001 TM-002 TM-003 TM-007 TM-008",self.edge_test): return
        if not self.check("G03-16","Independent receipt and identity matching","TM-016 TM-021",self.proof): return
        if not self.check("G03-17","Gateway instance stable","TM-031",lambda:self.gateway_stable()): return
        self.add("G03-M01","Manual acceptance","TM-004 TM-007","REVIEW","Review KIC sync, HTTPS-only behavior, exposure, key hygiene, cleanup and SpeechOPS.",False)
        self.add("G03-M02","Operation authorization / network enforcement","TM-004 TM-007","DEFERRED","Identity observation proves only the isolated gateway path; runtime policy and trusted PEP integration are later Gates.",False)
    def gateway_stable(self):
        old=self.proxy_uid
        ok,_=self.internal_proxy()
        return ok and old==self.proxy_uid,"Same single ready gateway Pod before and after tests"

def report(v):
    run=f"gate03-{v.cfg['lab_id']}-{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"
    out=v.evidence/run; out.mkdir(parents=True,exist_ok=False)
    rs=[asdict(r) for r in v.results]; mandatory=[r for r in rs if r["mandatory"]]
    status="FAIL" if any(r["status"]=="FAIL" for r in mandatory) else "INCONCLUSIVE" if not mandatory or any(r["status"]!="PASS" for r in mandatory) else "PASS"
    meta={"run_id":run,"gate":"03","phase":v.phase,"jira_epic":"KONG-4","lab_id":v.cfg["lab_id"],"timestamp":g1.utc(),
          "gate02_run_id":v.gate_cfg["gate02_run_id"],"lab_config_sha256":config_hash(v.cfg),
          "gate03_config_sha256":config_hash(v.gate_cfg),"object_uids":v.object_uids,
          "namespace_uids":v.namespace_uids,"backend_pod_uids":{r:b["uid"] for r,b in v.backends.items()},
          "proxy_uid":v.proxy_uid,"consumer_ids":v.consumer_ids,"baseline_run":v.baseline,
          "manual_signoff_required":True,"validator_sha256":sha(Path(__file__).read_bytes())}
    (out/"run-metadata.json").write_text(json.dumps(meta,indent=2)+"\n")
    (out/"gate-results.json").write_text(json.dumps({"status":status,"checks":rs,"manual_signoff_required":True},indent=2)+"\n")
    (out/"gate-report.md").write_text("# Gate 03 validation\n\nRun: "+run+"\n\nPhase: "+v.phase+"\n\nAutomated status: **"+status+"**\n\nHuman acceptance required. AuthN only.\n\n|Check|Status|Detail|\n|---|---|---|\n"+"\n".join(f"|{r['check_id']}|{r['status']}|{r['detail']}|" for r in rs)+"\n")
    (out/"sanitized-events.jsonl").write_text("".join(json.dumps(x,separators=(",",":"))+"\n" for x in v.events))
    suite=ET.Element("testsuite",name="gate03",tests=str(len(rs)),failures=str(sum(x["status"]=="FAIL" for x in rs)),errors=str(sum(x["status"]=="INCONCLUSIVE" for x in rs)),skipped=str(sum(x["status"] in {"REVIEW","DEFERRED"} for x in rs)))
    for r in rs:
        c=ET.SubElement(suite,"testcase",name=r["check_id"],classname="gate03")
        if r["status"]!="PASS": ET.SubElement(c,{"FAIL":"failure","INCONCLUSIVE":"error","REVIEW":"skipped","DEFERRED":"skipped"}[r["status"]],message=r["detail"])
    ET.ElementTree(suite).write(out/"junit.xml",encoding="utf-8",xml_declaration=True)
    (out/"sha256-manifest.txt").write_text("".join(f"{sha((out/n).read_bytes())}  {n}\n" for n in sorted(G3_FILES)))
    print(f"\nAutomated {v.phase}: {status}; human acceptance required.\nEvidence: {out}")
    return {"PASS":0,"FAIL":1,"INCONCLUSIVE":2}[status]

def main():
    p=argparse.ArgumentParser(description=__doc__); cli_args(p)
    p.add_argument("--phase",choices=("preflight","verify","final"),required=True)
    p.add_argument("--credentials",type=Path,default=ROOT/"build/gate03/credentials")
    p.add_argument("--baseline-run")
    a=p.parse_args()
    try: lab,previous,cfg=read_configs(a.lab_config,a.gate02_config,a.config)
    except (OSError,ValueError,TypeError,g1.ConfigError): print("Invalid reviewed config",file=sys.stderr); return 2
    v=Gate03(lab,previous,cfg,a.phase,a.evidence_dir,a.credentials,a.baseline_run)
    try: v.run()
    except (OSError,ValueError,TypeError,KeyError,AttributeError,g1.CheckError):
        v.add("G03-ERR","Unexpected validation error","TM-031","INCONCLUSIVE","Validation failed safely; inspect environment without exposing secrets.")
    try: return report(v)
    except OSError: print("Evidence write failed",file=sys.stderr); return 2
if __name__=="__main__": sys.exit(main())
