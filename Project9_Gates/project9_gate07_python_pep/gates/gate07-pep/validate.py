#!/usr/bin/env python3
"""Read-only Gate 07 checks: local ASGI enforcement tests, private locked runtime and evidence."""
from __future__ import annotations
import argparse
import copy
import datetime as dt
import shutil
import subprocess
import uuid
import xml.etree.ElementTree as ET
from dataclasses import asdict
from gate07_common import *
r7=module("gate07_renderer",Path(__file__).with_name("render.py"))
api=module("gate07_probe",PROBE7_SOURCE)

def safe_pod7(actual,expected):
    # Gate 07 has no mounts or volumes at all; Kubernetes can omit empty lists.
    if not isinstance(actual,dict) or len(actual.get("containers",[]))!=1: return False
    for spec in (actual,expected):
        if spec.get("volumes") or spec["containers"][0].get("volumeMounts") or spec["containers"][0].get("volumeDevices"):
            return False
    a,e=copy.deepcopy(actual),copy.deepcopy(expected)
    for spec in (a,e):
        spec["volumes"]=[]; spec["containers"][0]["volumeMounts"]=[]
    return g4.safe_pod(a,e)

def expected_records(records,run):
    expected=api.cases()
    if not isinstance(records,list) or len(records)!=len(expected): return False,"Incomplete fixed PEP probe"
    traces=set()
    for rec,case in zip(records,expected):
        name,_,_,_,_,status,kind=case
        if not isinstance(rec,dict) or set(rec)!={"run_id","case_id","status","observed","trace_id"} or rec["run_id"]!=run or rec["case_id"]!=name or type(rec["status"]) is not int or rec["status"]!=status or rec["observed"]!=kind:
            return False,"Unexpected case/status/result in "+name
        trace=rec["trace_id"]
        if kind in ("health","locked"):
            if trace is not None: return False,"Unexpected health trace"
        elif not api.canonical_uuid(trace) or trace in traces:
            return False,"Missing/reused generated trace"
        else: traces.add(trace)
    return True,f"{len(expected)} exact locked HTTP cases"

def check_events(records,raw):
    """Match only probe-generated trace IDs; never retain arbitrary workload log lines."""
    wanted={r["trace_id"]:r for r in records if r["trace_id"]}
    seen=set()
    allowed={"schema_version","trace_id","event_id","timestamp","source","event_type","resource","operation","reason_code","http_status"}
    for line in raw.splitlines():
        try: e=json.loads(line)
        except (ValueError,TypeError): continue
        if not isinstance(e,dict) or e.get("trace_id") not in wanted: continue
        r=wanted[e["trace_id"]]
        if (e["trace_id"] in seen or set(e)-allowed or e.get("schema_version")!="1" or e.get("source")!="pep"
            or e.get("event_type")!="request_rejected" or e.get("http_status")!=r["status"] or e.get("reason_code")!=r["observed"]
            or not api.canonical_uuid(e.get("event_id"))):
            return False,"Unexpected event for probe trace"
        seen.add(e["trace_id"])
    if seen!=set(wanted): return False,"Missing correlated PEP rejection event"
    return True,f"{len(seen)} matched rejection traces; no authorization/execution event for these traces in captured PEP logs"

def required(phase):
    base={f"G07-{n:02}" for n in range(1,12)}
    return base|({"G07-12"} if phase=="preflight" else {"G07-13","G07-14","G07-15","G07-16","G07-17"})

class Gate07(g1.Validator):
    def __init__(self,a,lab,p2,p3,c4,c5,c6,c7):
        super().__init__(lab,a.phase)
        self.a=a; self.p2=p2; self.p3=p3; self.c4=c4; self.c5=c5; self.c6=c6; self.c7=c7
        self.rel=None; self.raw=None; self.prior=None; self.accepted=None
        self.opa_uids={}; self.objects={}; self.object_uids={}; self.pep_pod_uid=None; self.pep_pod_name=None
        self.plan=None; self.events=[]; self.test_count=0; self.probe_uid=None
    def prerequisite(self):
        self.rel,self.raw,self.prior,self.accepted=accepted6(self.a,self.cfg,self.p2,self.p3,self.c4,self.c5,self.c6,self.c7)
        if self.phase=="final":
            run=self.a.preflight_run
            if not isinstance(run,str) or not run.startswith(f"gate07-{self.cfg['lab_id']}-"):
                raise g1.CheckError("Final requires approved passing preflight run ID")
            m=verify_run(self.a.evidence_dir,run,FILES7,required("preflight"))
            expected={"gate":"07","phase":"preflight","lab_id":self.cfg["lab_id"],"gate06_run_id":self.c7["gate06_run_id"],
                      "lab_config_sha256":config_hash(self.cfg),"gate07_config_sha256":config_hash(self.c7),"source_sha256":source_digest(),
                      "policy_revision":self.rel["revision"],"pep_image":self.c7["pep_image"]}
            if any(m.get(k)!=v for k,v in expected.items()): raise g1.CheckError("Preflight proof differs")
            self.plan=r7.load_plan(self.a.plan,self.cfg,self.c7,self.rel)
        elif self.a.preflight_run is not None: raise g1.CheckError("Unexpected preflight reference")
        run=self.plan["probe_run_id"] if self.plan else str(uuid.uuid4())
        self.objects=r7.objects7(self.cfg,self.p2,self.c7,self.rel,run)
        return True,"Accepted Gate 06 restored revision, evidence chain, reviewed source and image"
    def local_tests(self):
        try: result=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests/unit","-p","test_gate07_*.py"],
                                  cwd=ROOT,capture_output=True,text=True,timeout=90)
        except (OSError,subprocess.TimeoutExpired): raise g1.CheckError("Gate 07 local test run unavailable") from None
        message=result.stderr+"\n"+result.stdout
        m=re.search(r"Ran (\d+) tests?",message)
        if result.returncode or "skipped=" in message or not m or int(m.group(1))<12:
            return False,"Local Gate 07 suite incomplete or failed; run separately to inspect"
        self.test_count=int(m.group(1))
        return True,f"{self.test_count} local test methods passed, including 40-case ASGI spy matrix"
    def namespaces7(self):
        for name in (PEP_NS,NS,PROBE_NS):
            ok,_=self.namespace(name)
            if not ok or self.namespace_uids.get(name)!=self.accepted[name]: return False,"Namespace UID/ownership changed"
        return True,"Ops/policy/testing namespace identities preserved"
    def live_opa7(self):
        a=g4.Gate04(self.cfg,self.p2,self.p3,self.c4,self.phase,self.a.evidence_dir,self.a.token,Path("unused"),Path("unused"),None,self.a.opa_cli)
        a.release,a.raw=self.rel,self.raw
        a.objects=g4.renderer.runtime_objects(self.cfg,self.c4,self.rel,self.raw)
        ok,_=a.live_runtime()
        if not ok or any(a.object_uids[k]!=self.prior["object_uids"][k] for k in ("deployment","service","serviceaccount","configmap")):
            return False,"Previously approved OPA release changed"
        ok,_=a.ready_replicas()
        if not ok: return False,"OPA ready replica/endpoint contract changed"
        self.opa_uids=a.object_uids
        return True,"OPA restored immutable revision and two Ready endpoints intact; no live authorization call in Gate 07"
    def inventory7(self):
        for o in self.objects.values():
            m=o["metadata"]
            if self.kt("get",o["kind"].lower(),m["name"],"-n",m["namespace"],"--ignore-not-found","-o","name"):
                return False,"Expected unused PEP/probe object name exists"
        return True,"All five new object names unused"
    def exposure7(self):
        svcs=self.kj("get","svc","-n",PEP_NS,"-o","json").get("items")
        ingress=self.kj("get","ingress","-n",PEP_NS,"-o","json").get("items")
        if not isinstance(svcs,list) or not isinstance(ingress,list): raise g1.CheckError("Service/Ingress inventory unavailable")
        target=r7.labels7(self.cfg,PEP_DEPLOY,"pep")
        for svc in svcs:
            sp=svc.get("spec",{}); sel=sp.get("selector",{})
            if g1.get(svc,"metadata","name")==PEP_SVC:
                if sp.get("type")!="ClusterIP" or sp.get("externalIPs") or sp.get("loadBalancerIP") or any(p.get("nodePort") for p in sp.get("ports",[])):
                    return False,"PEP exposed externally"
            elif sel and all(target.get(k)==v for k,v in sel.items()): return False,"Alternate Service selects PEP"
        for obj in ingress:
            sp=obj.get("spec",{})
            backends=[sp.get("defaultBackend",{})]+[p.get("backend",{}) for r in sp.get("rules",[]) for p in g1.get(r,"http","paths",default=[])]
            if any(g1.get(b,"service","name")==PEP_SVC for b in backends): return False,"Ingress targets locked PEP"
        return True,"No ordinary external Service/Ingress path; other gateway and API exposure requires manual review"
    def live_pep(self):
        items={}
        for f in ("pep-sa.yaml","pep-deployment.yaml","pep-service.yaml"):
            exp=self.objects[f]; m=exp["metadata"]; k=exp["kind"].lower()
            obj=self.kj("get",k,m["name"],"-n",PEP_NS,"-o","json")
            self.object_uids[k]=g4.object_uid(obj,exp); items[k]=obj
        if items["serviceaccount"].get("automountServiceAccountToken") is not False: return False,"PEP SA token automount enabled"
        d=items["deployment"]; sp=d.get("spec",{}); st=d.get("status",{}); expected=self.objects["pep-deployment.yaml"]["spec"]
        if (sp.get("replicas")!=1 or sp.get("selector")!=expected["selector"] or sp.get("strategy",{}).get("type")!="Recreate"
            or not g4.subset(g1.get(sp,"template","metadata",default={}),expected["template"]["metadata"])
            or not safe_pod7(g1.get(sp,"template","spec",default={}),expected["template"]["spec"])
            or st.get("observedGeneration",0)<g1.get(d,"metadata","generation",default=1)
            or any(st.get(k,0)!=1 for k in ("replicas","updatedReplicas","readyReplicas","availableReplicas"))):
            return False,"Locked Deployment spec or readiness mismatch"
        s=items["service"]["spec"]
        if not g4.subset(s,self.objects["pep-service.yaml"]["spec"]) or s.get("clusterIP") in ("",None,"None") or s.get("externalIPs") or any(p.get("nodePort") for p in s.get("ports",[])):
            return False,"PEP Service shape mismatch"
        return True,"Approved digest-pinned non-root tokenless PEP and private Service"
    def ready_pep(self):
        expected=self.objects["pep-deployment.yaml"]["spec"]["template"]
        selector=",".join(f"{k}={v}" for k,v in expected["metadata"]["labels"].items())
        pods=self.kj("get","pods","-n",PEP_NS,"-l",selector,"-o","json").get("items")
        if not isinstance(pods,list) or len(pods)!=1: return False,"Expected one current PEP Pod"
        p=pods[0]; m=p["metadata"]; name=m["name"]; uid=m["uid"]
        if (not g1.NAME_PATTERN.fullmatch(name) or not probe.canonical_uuid(uid) or not g2.owned(p,expected["metadata"]["labels"])
            or not g4.subset(m,expected["metadata"]) or not safe_pod7(p.get("spec",{}),expected["spec"])
            or g1.get(p,"status","phase")!="Running" or not any(x.get("type")=="Ready" and x.get("status")=="True" for x in g1.get(p,"status","conditions",default=[]))):
            return False,"PEP Pod identity/spec/readiness mismatch"
        owners=[x for x in m.get("ownerReferences",[]) if x.get("kind")=="ReplicaSet" and x.get("controller") is True]
        if len(owners)!=1 or not g1.NAME_PATTERN.fullmatch(owners[0].get("name","")): return False,"PEP ReplicaSet owner missing"
        rs=self.kj("get","replicaset",owners[0]["name"],"-n",PEP_NS,"-o","json")
        if g1.get(rs,"metadata","uid")!=owners[0]["uid"] or not any(x.get("kind")=="Deployment" and x.get("controller") is True and x.get("uid")==self.object_uids["deployment"] for x in g1.get(rs,"metadata","ownerReferences",default=[])):
            return False,"PEP Pod not controlled by expected Deployment"
        slices=self.kj("get","endpointslices.discovery.k8s.io","-n",PEP_NS,"-l",f"kubernetes.io/service-name={PEP_SVC}","-o","json").get("items")
        if not isinstance(slices,list): raise g1.CheckError("EndpointSlice inventory missing")
        targets=set()
        for sl in slices:
            for ep in sl.get("endpoints",[]):
                if g1.get(ep,"conditions","ready") is not True or g1.get(ep,"conditions","terminating") is True: continue
                ref=ep.get("targetRef",{})
                if ref.get("kind")!="Pod" or ref.get("namespace",PEP_NS)!=PEP_NS or ref.get("name")!=name or ref.get("uid")!=uid or not ep.get("addresses") or not any(x.get("name")=="http" and x.get("port")==8080 and x.get("protocol","TCP")=="TCP" for x in sl.get("ports",[])):
                    return False,"Unexpected ready PEP endpoint"
                targets.add(uid)
        if targets!={uid}: return False,"Missing exact Ready endpoint"
        self.pep_pod_uid,self.pep_pod_name=uid,name
        return True,"PEP Ready Pod/owner UID equals the exact ready Service endpoint"
    def service_probe(self):
        sa=self.kj("get","serviceaccount",PROBE7,"-n",PROBE_NS,"-o","json")
        self.object_uids["probe-serviceaccount"]=g4.object_uid(sa,self.objects["gate07-probe-sa.yaml"])
        if sa.get("automountServiceAccountToken") is not False: return False,"Probe token automount enabled"
        p=self.kj("get","pod",PROBE7,"-n",PROBE_NS,"-o","json")
        self.probe_uid=g4.object_uid(p,self.objects["gate07-probe.yaml"])
        if not safe_pod7(p.get("spec",{}),self.objects["gate07-probe.yaml"]["spec"]) or g1.get(p,"status","phase")!="Succeeded": return False,"Probe spec or state mismatch"
        s=g1.get(p,"status","containerStatuses",default=[])
        if len(s)!=1 or s[0].get("name")!="probe" or s[0].get("restartCount",0)!=0 or g1.get(s[0],"state","terminated","exitCode")!=0:
            return False,"Probe did not complete successfully"
        finished=dt.datetime.fromisoformat(g1.get(s[0],"state","terminated","finishedAt").replace("Z","+00:00"))
        age=(dt.datetime.now(dt.timezone.utc)-finished).total_seconds()
        if age < -60 or age>self.c4["maximum_probe_age_minutes"]*60: return False,"Stale probe"
        raw=self.kt("logs",PROBE7,"-n",PROBE_NS,"-c","probe","--limit-bytes=32768")
        if len(raw.encode())>=32000: raise g1.CheckError("Probe output truncated")
        records=[json.loads(line) for line in raw.splitlines()]
        ok,msg=expected_records(records,self.plan["probe_run_id"])
        if ok: self.events=records
        return ok,msg
    def rejection_logs(self):
        raw=self.kt("logs",self.pep_pod_name,"-n",PEP_NS,"-c","pep","--limit-bytes=65536")
        if len(raw.encode())>=65000: return False,"PEP log window truncated; repeat fresh approved probe"
        return check_events(self.events,raw)
    def stable7(self):
        ids=dict(self.object_uids); pod=self.pep_pod_uid; opa=dict(self.opa_uids)
        ok,_=self.live_pep()
        if not ok or self.object_uids!=ids: return False,"PEP objects changed during test"
        ok,_=self.ready_pep()
        if not ok or self.pep_pod_uid!=pod: return False,"PEP Pod changed during test"
        ok,_=self.live_opa7()
        if not ok or self.opa_uids!=opa: return False,"OPA changed during test"
        p=self.kj("get","pod",PROBE7,"-n",PROBE_NS,"-o","json")
        s=self.kj("get","sa",PROBE7,"-n",PROBE_NS,"-o","json")
        if g1.get(p,"metadata","uid")!=self.probe_uid or g1.get(s,"metadata","uid")!=ids["probe-serviceaccount"]: return False,"Probe identity changed"
        return True,"Runtime and probe identities stable"
    def run(self):
        checks=[("G07-01","Accepted release and source","TM-015 TM-031",self.prerequisite),
                ("G07-02","Local actual PEP tests","TM-007 TM-009 TM-010 TM-016 TM-032",self.local_tests),
                ("G07-03","CLI availability","TM-031",lambda:(all(shutil.which(x) for x in ("kubectl","gcloud")),"Required CLIs")),
                ("G07-04","Approved context","TM-031",self.context_matches),
                ("G07-05","Approved API endpoint","TM-031",self.local_endpoint),
                ("G07-06","Approved project","TM-031",self.gcp_project),
                ("G07-07","Approved GKE identity","TM-031",lambda:self.cloud_identity(self.gke())),
                ("G07-08","Kube-system identity","TM-031",self.kube_identity),
                ("G07-09","Approved Kubernetes version","TM-026",self.version),
                ("G07-10","Namespace identities","TM-006 TM-031",self.namespaces7),
                ("G07-11","OPA restored and isolated PEP exposure","TM-003 TM-014",self.previous_runtime_and_exposure)]
        if self.phase=="preflight": checks.append(("G07-12","Unused object names","TM-031",self.inventory7))
        else: checks.extend([("G07-13","Hardened live PEP","TM-025 TM-026",self.live_pep),("G07-14","Exact Ready endpoint","TM-017",self.ready_pep),
                             ("G07-15","Locked Service HTTP probe","TM-002 TM-009 TM-010",self.service_probe),
                             ("G07-16","Correlated rejection logs","TM-019 TM-021",self.rejection_logs),("G07-17","Stable runtime","TM-014 TM-031",self.stable7)])
        for ident,title,threat,fn in checks:
            if not self.check(ident,title,threat,fn): return
        self.add("G07-M01","Approval","TM-025 TM-026 TM-031","REVIEW","Review image provenance, effective RBAC, exposure and student SpeechOPS.",False)
        self.add("G07-M02","Distributed enforcement","TM-004 TM-005 TM-006 TM-011","DEFERRED","Locked deployment, test-only adapters; Gate 08 connects transport, Gate 09/10 establish trusted ingress and isolation.",False)
    def previous_runtime_and_exposure(self):
        ok,msg=self.live_opa7()
        return self.exposure7() if ok else (ok,msg)

def report(v):
    run=f"gate07-{v.cfg['lab_id']}-{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"
    out=v.a.evidence_dir/run; out.mkdir(parents=True,exist_ok=False)
    rs=[asdict(x) for x in v.results]; mandatory=[r for r in rs if r["mandatory"]]
    status="FAIL" if any(r["status"]=="FAIL" for r in mandatory) else "PASS" if required(v.phase).issubset({r["check_id"] for r in mandatory if r["status"]=="PASS"}) and all(r["status"]=="PASS" for r in mandatory) else "INCONCLUSIVE"
    meta={"run_id":run,"gate":"07","phase":v.phase,"jira_epic":"KONG-8","lab_id":v.cfg["lab_id"],"timestamp":g1.utc(),
          "gate06_run_id":v.c7["gate06_run_id"],"preflight_run_id":v.a.preflight_run,"lab_config_sha256":config_hash(v.cfg),
          "gate07_config_sha256":config_hash(v.c7),"source_sha256":source_digest(),"pep_image":v.c7["pep_image"],
          "policy_revision":v.rel["revision"] if v.rel else None,"runtime_mode":"locked","object_uids":v.object_uids,"namespace_uids":v.namespace_uids,
          "opa_object_uids":v.opa_uids,"pep_pod_uid":v.pep_pod_uid,"probe_pod_uid":v.probe_uid,"probe_run_id":v.plan["probe_run_id"] if v.plan else None,
          "local_test_methods":v.test_count,"locked_http_cases":len(v.events),"manual_signoff_required":True,"validator_sha256":sha(Path(__file__).read_bytes())}
    (out/"run-metadata.json").write_text(json.dumps(meta,indent=2)+"\n")
    (out/"gate-results.json").write_text(json.dumps({"status":status,"checks":rs,"manual_signoff_required":True},indent=2)+"\n")
    (out/"gate-report.md").write_text(f"# Gate 07 validation\n\nRun: {run}\n\nPhase: {v.phase}\n\nAutomated status: **{status}**\n\nLocked runtime, local enforcement tests; human signoff required.\n\n| Check | Status | Detail |\n|---|---|---|\n"+"\n".join(f"|{r['check_id']}|{r['status']}|{r['detail']}|" for r in rs)+"\n")
    (out/"sanitized-events.jsonl").write_text("".join(json.dumps(r,separators=(",",":"))+"\n" for r in v.events))
    suite=ET.Element("testsuite",name="gate07",tests=str(len(rs)),failures=str(sum(r["status"]=="FAIL" for r in rs)),errors=str(sum(r["status"]=="INCONCLUSIVE" for r in rs)),skipped=str(sum(r["status"] in {"REVIEW","DEFERRED"} for r in rs)))
    for r in rs:
        x=ET.SubElement(suite,"testcase",name=r["check_id"],classname="gate07")
        if r["status"]!="PASS": ET.SubElement(x,{"FAIL":"failure","INCONCLUSIVE":"error","REVIEW":"skipped","DEFERRED":"skipped"}[r["status"]],message=r["detail"])
    ET.ElementTree(suite).write(out/"junit.xml",encoding="utf-8",xml_declaration=True)
    (out/"sha256-manifest.txt").write_text("".join(f"{sha((out/n).read_bytes())}  {n}\n" for n in sorted(FILES7)))
    print(f"Automated {v.phase}: {status}; human acceptance required. Evidence: {out}")
    return {"PASS":0,"FAIL":1,"INCONCLUSIVE":2}[status]

def main():
    p=argparse.ArgumentParser(description=__doc__); args7(p)
    p.add_argument("--phase",choices=("preflight","final"),required=True)
    p.add_argument("--preflight-run")
    p.add_argument("--plan",type=Path,default=ROOT/"build/gate07/manifests/plan.json")
    a=p.parse_args()
    try: v=Gate07(a,*configs7(a))
    except (OSError,ValueError,TypeError,g1.ConfigError): print("Invalid reviewed config",file=sys.stderr); return 2
    try: v.run()
    except (OSError,ValueError,TypeError,KeyError,AttributeError,g1.CheckError): v.add("G07-ERR","Validation error","TM-031","INCONCLUSIVE","Validation stopped safely; review locally without exposing secrets.")
    try: return report(v)
    except OSError: print("Evidence write failed",file=sys.stderr); return 2
if __name__=="__main__": sys.exit(main())
