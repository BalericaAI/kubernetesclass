#!/usr/bin/env python3
"""Read-only checks for Gate 08 transitions, live probes and independent backend evidence."""
from common8 import *
r8=module("gate08_renderer",Path(__file__).with_name("render.py"))
import base64,datetime as dt,uuid,shutil,subprocess,ssl,http.client
from dataclasses import asdict
from gate08.transport import Envelope,ENVELOPE
from pep.schemas import strict_json
import xml.etree.ElementTree as ET

PHASES=("preflight","baseline","outage","final")
MODES={"baseline":"baseline","outage":"outage","final":"recovery"}
def required(phase):
    return {"G08-"+str(n).zfill(2) for n in range(1,13)}|({"G08-13"} if phase=="preflight" else {"G08-14","G08-15","G08-16"})

def records8(rows,mode,run,revision):
    if not isinstance(rows,list) or len(rows)!=len(cases(mode)):raise g1.CheckError("Incomplete matrix")
    seen=set(); eventids=set()
    for i,(row,(p,r,o,status)) in enumerate(zip(rows,cases(mode))):
        if not isinstance(row,dict) or any(type(row.get(k)) is not int for k in ("case_id","status","dispatches")) or set(row)!={"run_id","case_id","principal","resource","operation","trace_id","status","dispatches","backend_event_id","events"} or (row["run_id"],row["case_id"],row["principal"],row["resource"],row["operation"],row["status"],row["dispatches"])!=(run,i,p,r,o,status,int(status==200)):
            raise g1.CheckError("Unexpected exact matrix record")
        t=row["trace_id"]
        if not probe.canonical_uuid(t) or t in seen:raise g1.CheckError("Unexpected duplicate or invalid trace")
        seen.add(t)
        es=row["events"]; expected=[("authorization_decision","allow","explicit_allow",None),("execution_outcome",None,"backend_success",200)] if status==200 else [("authorization_decision","deny","scope_denied",403)] if status==403 else [("authorization_decision","indeterminate","policy_unavailable",503)]
        if len(es)!=len(expected):raise g1.CheckError("Unexpected event count")
        from pep.telemetry import Event
        for e,(typ,decision,reason,code) in zip(es,expected):
            em=Event.model_validate(e,strict=True)
            if (em.trace_id,em.principal,em.resource,em.operation,em.event_type,em.decision,em.reason_code,em.http_status)!=(t,p,r,o,typ,decision,reason,code) or em.event_id in eventids or em.policy_revision!=(revision if status in (200,403) else None):
                raise g1.CheckError("Authorization/execution event does not match")
            eventids.add(em.event_id)
        if status==200:
            if not probe.canonical_uuid(row["backend_event_id"]) or es[1].get("backend_event_id")!=row["backend_event_id"] or es[1].get("execution_outcome")!="success":raise g1.CheckError("Missing correlated execution")
        elif row["backend_event_id"] is not None:raise g1.CheckError("Denied operation has receipt")
    return rows

def correlate8(rows,logs,backends):
    targets={r["trace_id"]:r for r in rows}
    if len(targets)!=len(rows):raise g1.CheckError("Trace reused across tests")
    seen={}
    for kingdom,raw in logs.items():
        for line in raw.splitlines():
            try:e=json.loads(line)
            except ValueError:continue
            if not isinstance(e,dict) or e.get("trace_id") not in targets:continue
            rec=BackendReceipt.model_validate(e,strict=True)
            row=targets[rec.trace_id]
            if row["status"]!=200 or rec.trace_id in seen or rec.event_id!=row["backend_event_id"] or (rec.resource,rec.operation,rec.backend_instance)!=(kingdom,row["operation"],backends[kingdom]["uid"]) or kingdom!=row["resource"]:
                raise g1.CheckError("Unexpected backend execution or wrong receipt")
            seen[rec.trace_id]=rec.event_id
    if set(seen)!={r["trace_id"] for r in rows if r["status"]==200}:raise g1.CheckError("Missing independent backend receipt")
    return len(seen)

class Gate08(g1.Validator):
    def __init__(self,a,lab,p2,p3,c4,c5,c6,c7,c8):
        super().__init__(lab,a.phase); self.a=a; self.p2=p2; self.p3=p3; self.c4=c4; self.c5=c5; self.c6=c6; self.c7=c7; self.c8=c8
        self.rel=None; self.opa={}; self.pep={}; self.backends={}; self.rows=[]; self.run_ids={}; self.history=[]; self.probe_uids={}; self.replicas={}; self.matches=0
    def prior(self):
        self.old,self.raw,self.m6,self.m7,self.ns=prior8(self.a,self.cfg,self.p2,self.p3,self.c4,self.c5,self.c6,self.c7,self.c8)
        self.rel,self.new=release8(self.old,self.raw)
        self.run_ids=r8.load_plan(self.a,self.cfg,self.c8,self.rel)
        self.objects=r8.objects8(self.cfg,self.p2,self.c4,self.c7,self.c8,self.old,self.rel,self.new,self.run_ids)
        idx=PHASES.index(self.phase)
        ref=self.a.previous_run
        for expected in reversed(PHASES[:idx]):
            if not isinstance(ref,str) or not ref.startswith("gate08-"+self.cfg["lab_id"]+"-"):raise g1.CheckError("Missing approved previous phase")
            m=verify_run(self.a.evidence_dir,ref,FILES8,required(expected))
            want={"phase":expected,"gate":"08","lab_id":self.cfg["lab_id"],"gate08_config_sha256":config_hash(self.c8),"lab_config_sha256":config_hash(self.cfg),"revision":self.rel["revision"],"runs":self.run_ids,"source_sha256":source8()}
            if any(m.get(k)!=v for k,v in want.items()):raise g1.CheckError("Previous phase mismatches")
            self.history.append(m); ref=m.get("previous_run")
        if ref is not None:raise g1.CheckError("Unexpected preceding phase")
        return True,"Accepted Gate 07 and sequential approved release/evidence plan"
    def local(self):
        r8.policy_suite(self.a,self.c4,self.new)
        p=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests/unit","-p","test_gate08_*.py"],cwd=ROOT,capture_output=True,text=True,timeout=90)
        if p.returncode or "skipped=" in p.stderr or "Ran 0 tests" in p.stderr:return False,"Local Gate 08 test suite failed"
        return True,"OPA strict compile/regression and local HTTP transport tests passed"
    def namespaces(self):
        orig=gate01_metadata(self.a.evidence_dir,self.cfg,self.p2)["namespace_uids"]
        for n in (PEP_NS,NS,PROBE_NS,"falcon","lindworm"):
            ok,_=self.namespace(n)
            if not ok or self.namespace_uids.get(n)!=orig.get(n):return False,"Namespace identity changed"
        return True,"Approved namespace UIDs"
    def backends8(self):
        b=g2.Gate02(self.cfg,self.p2,self.phase,self.a.evidence_dir,None,None)
        for r in ("falcon","lindworm"):
            ok,msg=b.live_backend(r)
            if not ok:return False,msg
            obj=b.kj("get","pod",b.backends[r]["name"],"-n",r,"-o","json")
            if any(c.get("restartCount",0)!=0 for c in obj.get("status",{}).get("containerStatuses",[])):return False,"Backend restarted; proof window invalid"
        self.backends=b.backends
        if any(m["backends"]!=self.backends for m in self.history):return False,"Backend identity changed between phases"
        return True,"Both original hardened services have one stable Ready backend"
    def opa8(self):
        oldphase=self.phase=="preflight"; release,raw=(self.old,self.raw) if oldphase else (self.rel,self.new)
        v=g4.Gate04(self.cfg,self.p2,self.p3,self.c4,self.phase,self.a.evidence_dir,self.a.token,Path("unused"),Path("unused"),None,self.a.opa_cli)
        v.release,v.raw=release,raw; v.objects=g4.renderer.runtime_objects(self.cfg,self.c4,release,raw)
        if self.phase=="outage":
            # Zero endpoints plus scale 0, no old Pod. Confirm exact reviewed template below.
            d=self.kj("get","deployment",DEPLOY,"-n",NS,"-o","json")
            exp=v.objects["opa-deployment.yaml"]["spec"]; sp=d["spec"]
            if sp.get("replicas")!=0 or sp.get("selector")!=exp["selector"] or sp.get("strategy",{}).get("type")!="Recreate" or not g4.subset(sp["template"]["metadata"],exp["template"]["metadata"]) or not g4.safe_pod(sp["template"]["spec"],exp["template"]["spec"]) or d["status"].get("replicas",0)!=0 or d["status"].get("observedGeneration",0)<d["metadata"]["generation"]:
                return False,"Approved OPA Deployment not fully scaled to zero"
            sel=",".join(f"{k}={val}" for k,val in labels(self.cfg).items())
            if self.kj("get","pods","-n",NS,"-l",sel,"-o","json")["items"]:return False,"OPA Pods still exist"
            ss=self.kj("get","endpointslices","-n",NS,"-l",f"kubernetes.io/service-name={SERVICE}","-o","json")["items"]
            if any(s.get("endpoints") for s in ss):return False,"OPA endpoints still exist"
            for kind,f in (("deployment","opa-deployment.yaml"),("service","opa-runtime-service.yaml"),("serviceaccount","opa-sa.yaml"),("configmap","opa-config.yaml")):
                ex=v.objects[f]; obj=self.kj("get",kind,ex["metadata"]["name"],"-n",NS,"-o","json"); v.object_uids[kind]=g4.object_uid(obj,ex)
                if kind=="configmap" and (obj.get("data")!=raw or obj.get("immutable") is not True or obj.get("binaryData")):return False,"OPA release changed"
                if kind=="service" and not g4.subset(obj["spec"],ex["spec"]):return False,"OPA service changed"
                if kind=="serviceaccount" and obj.get("automountServiceAccountToken") is not False:return False,"OPA SA changed"
            self.replicas={}
        else:
            ok,msg=v.live_runtime()
            if not ok:return False,msg
            ok,msg=v.ready_replicas()
            if not ok:return False,msg
            self.replicas=v.replica_uids
        self.opa=v.object_uids
        if any(self.opa[k]!=self.m6["object_uids"][k] for k in ("deployment","service","serviceaccount")):return False,"Persistent OPA resource changed"
        if oldphase and self.opa["configmap"]!=self.m6["object_uids"]["configmap"]:return False,"Gate 06 release differs"
        if not oldphase:
            if self.opa["configmap"]==self.m6["object_uids"]["configmap"] or any(m["opa"]["configmap"]!=self.opa["configmap"] for m in self.history if m["phase"]!="preflight"):return False,"Unexpected OPA revision object"
        return v.exposure()
    def pep8(self):
        expected=g7.r7.objects7(self.cfg,self.p2,self.c7,self.old,str(uuid.uuid4()))
        d=self.kj("get","deployment",PEP_DEPLOY,"-n",PEP_NS,"-o","json"); s=self.kj("get","service",PEP_SVC,"-n",PEP_NS,"-o","json"); sa=self.kj("get","sa",PEP_SA,"-n",PEP_NS,"-o","json")
        want=expected["pep-deployment.yaml"] if self.phase=="preflight" else self.objects["pep-deployment.yaml"]
        safe=g7.safe_pod7 if self.phase=="preflight" else g4.safe_pod
        self.pep={k:g4.object_uid(obj,expected[f]) for k,obj,f in (("deployment",d,"pep-deployment.yaml"),("service",s,"pep-service.yaml"),("serviceaccount",sa,"pep-sa.yaml"))}
        if any(self.pep[k]!=self.m7["object_uids"][k] for k in self.pep) or sa.get("automountServiceAccountToken") is not False:return False,"PEP ownership changed"
        sp=d["spec"]; es=want["spec"]
        if sp.get("replicas")!=1 or sp.get("selector")!=es["selector"] or sp.get("strategy",{}).get("type")!="Recreate" or not g4.subset(sp["template"]["metadata"],es["template"]["metadata"]) or not safe(sp["template"]["spec"],es["template"]["spec"]) or d["status"].get("readyReplicas")!=1 or d["status"].get("updatedReplicas")!=1 or d["status"].get("observedGeneration",0)<d["metadata"]["generation"]:
            return False,"Wrong PEP template or rollout"
        if not g4.subset(s["spec"],expected["pep-service.yaml"]["spec"]) or s["spec"].get("externalIPs") or any(p.get("nodePort") for p in s["spec"]["ports"]):return False,"PEP Service exposed or changed"
        ls=es["template"]["metadata"]["labels"]
        selector=",".join(f"{k}={val}" for k,val in ls.items())
        pods=self.kj("get","pods","-n",PEP_NS,"-l",selector,"-o","json")["items"]
        if len(pods)!=1:return False,"Expected one PEP Pod"
        p=pods[0]; uid=p["metadata"]["uid"]; self.pep["pod"]=uid
        if not probe.canonical_uuid(uid) or not safe(p["spec"],es["template"]["spec"]) or not g4.subset(p["metadata"],es["template"]["metadata"]) or not any(c.get("type")=="Ready" and c.get("status")=="True" for c in p["status"]["conditions"]):return False,"PEP Pod not ready or differs"
        owners=[x for x in p["metadata"].get("ownerReferences",[]) if x.get("kind")=="ReplicaSet" and x.get("controller") is True]
        if len(owners)!=1:return False,"PEP Pod owner missing"
        rs=self.kj("get","replicaset",owners[0]["name"],"-n",PEP_NS,"-o","json")
        if rs["metadata"]["uid"]!=owners[0]["uid"] or not any(x.get("uid")==self.pep["deployment"] and x.get("kind")=="Deployment" and x.get("controller") is True for x in rs["metadata"].get("ownerReferences",[])):return False,"PEP owner mismatch"
        ss=self.kj("get","endpointslices","-n",PEP_NS,"-l",f"kubernetes.io/service-name={PEP_SVC}","-o","json")["items"]
        ep=[e.get("targetRef",{}).get("uid") for sl in ss for e in sl.get("endpoints",[]) if e.get("conditions",{}).get("ready") is True]
        if not ep or set(ep)!={uid}:return False,"PEP endpoint mismatch"
        if any(m["pep"]["pod"]!=uid for m in self.history if m["phase"]!="preflight") or (self.phase!="preflight" and self.history[-1]["pep"]["pod"]==uid):return False,"PEP replaced after baseline"
        v=g7.Gate07(self.a,self.cfg,self.p2,self.p3,self.c4,self.c5,self.c6,self.c7)
        return v.exposure7()
    def inventory8(self):
        names=[("secret",SECRET,PEP_NS),("sa",PROBE_NAME,PEP_NS),("configmap",self.rel["configmap_name"],NS)]+[("pod",PROBE_NAME+"-"+m,PEP_NS) for m in MODES.values()]
        for k,n,ns in names:
            if self.kt("get",k,n,"-n",ns,"--ignore-not-found","-o","name"):return False,"New resource name already occupied"
        for k,n in (("pod",PROBE7),("sa",PROBE7)):
            if self.kt("get",k,n,"-n",PROBE_NS,"--ignore-not-found","-o","name"):return False,"Gate 07 probe cleanup incomplete"
        return True,"Gate 08 objects absent; previous probe cleaned"
    def secret8(self):
        s=self.kj("get","secret",SECRET,"-n",PEP_NS,"-o","json")
        if s.get("type")!="Opaque" or s.get("immutable") is not True or set(s.get("data",{}))!={"token","ca.crt"} or s["metadata"].get("labels",{}).get("daneel.lab/id")!=self.cfg["lab_id"]:return False,"Secret scope or ownership mismatch"
        if base64.b64decode(s["data"]["token"],validate=True)!=read_token(self.a.token).encode() or sha(base64.b64decode(s["data"]["ca.crt"],validate=True))!=self.c4["ca_sha256"]:return False,"Decision credential or CA mismatch"
        return True,"Read-only scoped credential matches previous approved token and trust root"
    def replica8(self):
        if self.phase=="outage": return True,"No replica; outage confirmed"
        token=read_token(self.a.token); ca=ssl.create_default_context(cafile=str(ca_path(self.c4)))
        ca.minimum_version=ssl.TLSVersion.TLSv1_2
        from gate04_opa_probe import TunnelHTTPS
        v=g4.Gate04(self.cfg,self.p2,self.p3,self.c4,self.phase,self.a.evidence_dir,self.a.token,Path("unused"),Path("unused"),None,self.a.opa_cli)
        for name,uid in sorted(self.replicas.items()):
            with g4.tunnel(v,name):
                for principal,expected in (("chewbacca",True),("darth-malgus",False)):
                    t=str(uuid.uuid4())
                    data={"schema_version":"1","trace_id":t,"principal":principal,"resource":"falcon","operation":"read","method":"GET"}
                    c=TunnelHTTPS(service_host(self.cfg),self.c4["local_https_port"],timeout=3,context=ca)
                    try:
                        c.request("POST",ENVELOPE,json.dumps({"input":data}),{"Authorization":"Bearer "+token,"Content-Type":"application/json","Accept-Encoding":"identity"})
                        response=c.getresponse()
                        if response.status!=200 or response.getheader("Content-Encoding","identity")!="identity":return False,"Replica decision HTTP error"
                        obj=Envelope.model_validate(strict_json(response.read(8193)),strict=True).result
                        if (obj.allow,obj.revision,obj.trace_id)!=(expected,self.rel["revision"],t):return False,"Replica envelope mismatches"
                    finally:c.close()
            if self.kj("get","pod",name,"-n",NS,"-o","json")["metadata"]["uid"]!=uid:return False,"Replica replaced during direct check"
        return True,"Both replicas independently returned matching allow and deny envelopes"
    def probe8(self):
        ok,msg=self.replica8()
        if not ok:return False,msg
        mode=MODES[self.phase]; name=PROBE_NAME+"-"+mode
        sa=self.kj("get","sa",PROBE_NAME,"-n",PEP_NS,"-o","json")
        g4.object_uid(sa,self.objects["probe-sa.yaml"])
        if sa.get("automountServiceAccountToken") is not False:return False,"Probe token automount"
        for prev in [m for m in MODES.values() if list(MODES.values()).index(m)<=list(MODES.values()).index(mode)]:
            n=PROBE_NAME+"-"+prev; obj=self.kj("get","pod",n,"-n",PEP_NS,"-o","json")
            exp=self.objects[prev+".yaml"]; uid=g4.object_uid(obj,exp)
            if not g4.safe_pod(obj["spec"],exp["spec"]) or obj["status"]["phase"]!="Succeeded":return False,"Probe incomplete or wrong image/spec"
            cs=obj["status"]["containerStatuses"]; 
            if len(cs)!=1 or cs[0].get("restartCount",0)!=0 or g1.get(cs[0],"state","terminated","exitCode")!=0:return False,"Probe failure"
            finished=dt.datetime.fromisoformat(cs[0]["state"]["terminated"]["finishedAt"].replace("Z","+00:00"))
            age=(dt.datetime.now(dt.timezone.utc)-finished).total_seconds()
            if age< -60 or age>180*60:return False,"Probe expired"
            if any(m["probe_uids"].get(prev,uid)!=uid for m in self.history):return False,"Probe UID changed"
            raw=self.kt("logs",n,"-n",PEP_NS,"-c","probe","--limit-bytes=131072")
            if len(raw.encode())>=130000:return False,"Probe logs truncated"
            rows=records8([json.loads(line) for line in raw.splitlines()],prev,self.run_ids[prev],self.rel["revision"])
            self.rows.extend(rows); self.probe_uids[prev]=uid
            for h in self.history:
                if prev in h["probe_uids"]:
                    prior_rows=[json.loads(line) for line in (self.a.evidence_dir/h["run_id"]/"sanitized-events.jsonl").read_text().splitlines()]
                    if [r for r in prior_rows if r["run_id"]==self.run_ids[prev]]!=rows:return False,"Previously accepted results changed"
        return True,f"{len(self.rows)} distributed cases; real locked runtime checked by each probe; {msg}"
    def logs8(self):
        logs={}
        for r,p in self.backends.items():
            raw=self.kt("logs",p["name"],"-n",r,"--limit-bytes=262144")
            if len(raw.encode())>=260000:return False,"Backend log truncated; cannot establish absence"
            logs[r]=raw
        self.matches=correlate8(self.rows,logs,self.backends)
        prior=(self.backends.copy(),self.opa.copy(),self.pep.copy(),self.replicas.copy())
        for fn in (self.backends8,self.opa8,self.pep8):
            ok,msg=fn()
            if not ok:return False,msg
        if prior!=(self.backends,self.opa,self.pep,self.replicas):return False,"Runtime changed while checking"
        if self.phase=="final" and set(self.replicas.values())&set(self.history[1]["replicas"].values()):return False,"Recovery did not establish new OPA Pods"
        return True,f"{self.matches} independent backend receipts; no matching backend receipt for denials/outage in captured logs"
    def run(self):
        checks=[("G08-01","Approved chain",self.prior),("G08-02","Local compile and tests",self.local),
        ("G08-03","CLI availability",lambda:(all(shutil.which(x) for x in ("kubectl","gcloud",self.a.opa_cli)),"Required CLIs")),
        ("G08-04","Context",self.context_matches),("G08-05","API endpoint",self.local_endpoint),("G08-06","GCP project",self.gcp_project),
        ("G08-07","GKE identity",lambda:self.cloud_identity(self.gke())),("G08-08","Cluster identity",self.kube_identity),("G08-09","Version",self.version),
        ("G08-10","Namespace UIDs",self.namespaces),("G08-11","OPA release and exposure",self.opa8),("G08-12","PEP and backend integrity",lambda:self.combo())]
        if self.phase=="preflight":checks.append(("G08-13","New names free",self.inventory8))
        else:checks.extend([("G08-14","Credential",self.secret8),("G08-15","Distributed probe",self.probe8),("G08-16","Independent receipts and stable runtime",self.logs8)])
        for k,title,fn in checks:
            if not self.check(k,title,"TM-014 TM-019 TM-031",fn):return
        self.add("G08-M01","Human review","TM-006 TM-031","REVIEW","Approve isolation, provenance, controlled outage and SpeechOPS; Gate 09 trust and Gate 10 bypass prevention still outstanding.",False)
    def combo(self):
        ok,msg=self.pep8()
        return self.backends8() if ok else (ok,msg)

def report(v):
    run=f"gate08-{v.cfg['lab_id']}-{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"
    out=v.a.evidence_dir/run; out.mkdir(parents=True,exist_ok=False)
    rs=[asdict(x) for x in v.results]; mandatory=[r for r in rs if r["mandatory"]]
    status="FAIL" if any(r["status"]=="FAIL" for r in mandatory) else "PASS" if required(v.phase).issubset({r["check_id"] for r in mandatory if r["status"]=="PASS"}) and all(r["status"]=="PASS" for r in mandatory) else "INCONCLUSIVE"
    meta={"run_id":run,"gate":"08","phase":v.phase,"jira_epic":"KONG-9","lab_id":v.cfg["lab_id"],"timestamp":g1.utc(),
        "gate07_run_id":v.c8["gate07_run_id"],"previous_run":v.a.previous_run,"gate08_config_sha256":config_hash(v.c8),"lab_config_sha256":config_hash(v.cfg),
        "revision":v.rel["revision"] if v.rel else None,"source_sha256":source8(),"runs":v.run_ids,"opa":v.opa,"replicas":v.replicas,"pep":v.pep,"backends":v.backends,
        "probe_uids":v.probe_uids,"case_count":len(v.rows),"matched_backend_receipts":v.matches,"manual_signoff_required":True}
    (out/"run-metadata.json").write_text(json.dumps(meta,indent=2)+"\n")
    (out/"gate-results.json").write_text(json.dumps({"status":status,"checks":rs,"manual_signoff_required":True},indent=2)+"\n")
    (out/"gate-report.md").write_text(f"# Gate 08 {v.phase}\n\nAutomated: **{status}**\n\n| Check | Status | Detail |\n|---|---|---|\n"+"\n".join(f"|{r['check_id']}|{r['status']}|{r['detail']}|" for r in rs)+"\n")
    (out/"sanitized-events.jsonl").write_text("".join(json.dumps(r,separators=(",",":"))+"\n" for r in v.rows))
    suite=ET.Element("testsuite",name="gate08",tests=str(len(rs)))
    for r in rs:
        t=ET.SubElement(suite,"testcase",name=r["check_id"])
        if r["status"]!="PASS":ET.SubElement(t,{"FAIL":"failure","INCONCLUSIVE":"error","REVIEW":"skipped"}[r["status"]],message=r["detail"])
    ET.ElementTree(suite).write(out/"junit.xml",encoding="utf-8",xml_declaration=True)
    (out/"sha256-manifest.txt").write_text("".join(f"{sha((out/n).read_bytes())}  {n}\n" for n in sorted(FILES8)))
    print("Automated",status,"evidence:",out)
    return {"PASS":0,"FAIL":1,"INCONCLUSIVE":2}[status]

def main():
    p=argparse.ArgumentParser(description=__doc__); args8(p);p.add_argument("--phase",required=True,choices=PHASES);p.add_argument("--previous-run");a=p.parse_args()
    try:v=Gate08(a,*configs8(a))
    except (OSError,ValueError,TypeError,g1.ConfigError):print("Invalid reviewed configuration",file=sys.stderr);return 2
    try:v.run()
    except (OSError,ValueError,TypeError,KeyError,AttributeError,g1.CheckError,subprocess.TimeoutExpired,http.client.HTTPException):v.add("G08-ERR","Validation error","TM-031","INCONCLUSIVE","Validation safely stopped; review locally.")
    return report(v)
if __name__=="__main__":sys.exit(main())
