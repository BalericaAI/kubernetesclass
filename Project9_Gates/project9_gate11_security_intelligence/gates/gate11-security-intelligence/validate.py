"""Validate Gate 11, replay through real private Kong, and verify PVC recovery."""
from common11 import *
import datetime as dt,time,ssl,http.client,subprocess,shutil
from dataclasses import asdict
import xml.etree.ElementTree as ET
from gate11.schemas import Observation,timestamp
from gate11.store import verify_snapshot
from gate11.correlate import correlate
PHASES=("preflight","live","final")
def required(phase):
    return {f"G11-{n:02}" for n in range(1,9)}|({"G11-09"} if phase=="preflight" else {"G11-10","G11-11","G11-12","G11-13","G11-14"}|({"G11-15"} if phase=="final" else set()))
def observer_pod_matches(actual,expected):
    if not g4.safe_pod(actual,expected) or actual["containers"][0].get("ports"):
        return False
    for a,e in zip(actual["volumes"],expected["volumes"]):
        if "projected" in e:
            x,y=a["projected"],e["projected"]
            if set(x)!=set(y):return False
            for src,want in zip(x["sources"],y["sources"]):
                if set(src)!=set(want):return False
                key=next(iter(want))
                if key=="serviceAccountToken" and src[key]!=want[key]:return False
                if key=="configMap" and (set(src[key])-set(want[key])-{"optional"} or src[key].get("optional") is True):return False
    return True
def decode_snapshot(raw,config):
    p=verify_snapshot(raw)
    wanted={"schema_version","store_id","config_sha256","revision","generated_at","last_success","health","error","retention_days_target","max_rows","event_count","events","findings"}
    if set(p)!=wanted or p["schema_version"]!="1" or p["revision"]!=config.approved_revision or p["config_sha256"]!=event_digest(config.model_dump(mode="json")) or not probe.canonical_uuid(p["store_id"]) or p["retention_days_target"]!=365 or p["max_rows"]!=2000 or p["event_count"]!=len(p["events"]) or p["event_count"]>2000:raise g1.CheckError("Snapshot structural mismatch")
    generated=timestamp(p["generated_at"]);age=(dt.datetime.now(dt.timezone.utc)-generated).total_seconds()
    if p["health"]!="healthy" or p["error"] is not None or not p["last_success"] or not 0<=age<=60 or not 0<=(generated-timestamp(p["last_success"])).total_seconds()<=60:raise g1.CheckError("Collector degraded or stale")
    events=[];seen=set()
    for row in p["events"]:
        if set(row)!={"observation","sha256"}:raise g1.CheckError("Unexpected record")
        e=Observation.model_validate(row["observation"],strict=True)
        if row["sha256"]!=e.hash or (e.origin,e.event_id) in seen or e.origin=="synthetic":raise g1.CheckError("Record hash, provenance or uniqueness mismatch")
        seen.add((e.origin,e.event_id));events.append(e)
    if {x.event_id:x.hash for x in events if x.origin=="accepted"}!={x.event_id:x.hash for x in config.accepted}:raise g1.CheckError("Accepted seed evidence changed")
    allowed={t.uid:t.role for t in config.targets}
    for e in events:
        if e.origin=="live":
            if e.source_ref not in allowed or timestamp(e.observed_at)<timestamp(config.live_since):raise g1.CheckError("Out-of-scope live event")
            if (allowed[e.source_ref]=="pep")!=(e.payload.kind=="pep") or e.payload.kind=="receipt" and e.payload.event.resource!=allowed[e.source_ref]:raise g1.CheckError("Source role mismatch")
    if p["findings"]!=correlate(events,config.approved_revision,p["generated_at"]):raise g1.CheckError("Finding derivation mismatch")
    return p,events
def verify_replay(p,events,rows):
    bytrace={}
    for e in events:
        if e.origin=="live":bytrace.setdefault(e.trace,[]).append(e)
    for r in rows:
        es=bytrace.get(r["trace_id"],[])
        expected=set(r["pep_event_ids"])|({r["backend_event_id"]} if r["backend_event_id"] else set())
        if {e.event_id for e in es}!=expected:return False
        findings=[f for f in p["findings"] if f["origin"]=="live" and f["trace_id"]==r["trace_id"]]
        code="authorized_execution" if r["status"]==200 else "authorization_denied"
        if len(findings)!=1 or findings[0]["code"]!=code or set(findings[0]["evidence_ids"])!=expected:return False
    return True
class Gate11(g1.Validator):
    def __init__(self,a,configs):
        self.a=a;self.configs=configs;self.lab=configs[0];self.c=configs[-1]
        super().__init__(self.lab,a.phase)
        self.hist=[];self.ids={};self.rows=[];self.matches=0;self.payload=None;self.events=[];self.snapshot_raw=None;self.pod_uid=None;self.pod_name=None;self.pvc_uid=None
    def prior(self):
        self.v,self.m10=accepted10(self.a,self.configs)
        self.config=config_for(self.a,self.lab,self.v,self.m10);self.objects=objects11(self.lab,self.c,self.config);self.plan=plan11(self.lab,self.c,self.m10,self.config,self.objects)
        root=self.a.gate11_output
        if {p.name for p in root.iterdir()}!=set(self.objects)|{"plan.json"} or json.loads((root/"plan.json").read_text())!=self.plan or any(json.loads((root/n).read_text())!=o for n,o in self.objects.items()):raise g1.CheckError("Reviewed render changed")
        ref=self.a.previous_run
        for phase in reversed(PHASES[:PHASES.index(self.phase)]):
            if not isinstance(ref,str) or not ref.startswith("gate11-"+self.lab["lab_id"]+"-"):raise g1.CheckError("Missing accepted phase")
            m=verify_run(self.a.evidence_dir,ref,FILES11,required(phase))
            if m.get("gate")!="11" or m.get("phase")!=phase or m.get("lab_id")!=self.lab["lab_id"] or m.get("plan")!=self.plan:raise g1.CheckError("Previous phase mismatch")
            if phase=="live" and (m.get("replay_count")!=5 or m.get("matched_backend_receipts")!=2 or not probe.canonical_uuid(m.get("store_id"))):raise g1.CheckError("Live replay proof incomplete")
            self.hist.append(m);ref=m.get("previous_run")
        if ref is not None:raise g1.CheckError("Unexpected phase chain")
        return True,"Accepted Gate 10 and fixed Gate 11 plan"
    def local(self):
        p=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests/unit","-p","test_gate11_*.py"],cwd=ROOT,capture_output=True,text=True,timeout=60)
        return p.returncode==0 and "Ran 0 tests" not in p.stderr and "skipped=" not in p.stderr,"Local deterministic correlation, store and manifest tests"
    def foundation(self):
        for fn in (self.context_matches,self.local_endpoint,self.gcp_project,self.kube_identity,self.v.foundation):
            ok,msg=fn()
            if not ok:return ok,msg
        ns=self.kj("get","ns",OBS,"-o","json")
        orig=gate01_metadata(self.a.evidence_dir,self.lab,self.configs[1])["namespace_uids"]
        if ns["metadata"]["uid"]!=orig[OBS] or ns["metadata"]["labels"].get("daneel.lab/id")!=self.lab["lab_id"]:return False,"Observability namespace mismatch"
        storage=self.kj("get","storageclass",self.c["storage_class"],"-o","json")
        if storage["metadata"]["name"]!=self.c["storage_class"]:return False,"StorageClass mismatch"
        return True,"Approved cluster, namespace and reviewed storage class"
    def protected(self):
        v=self.v
        for fn in (v.runtime,v.gateway_selector,v.discover,v.policy_inventory,v.dns):
            ok,msg=fn()
            if not ok:return ok,msg
        if v.targets!=self.m10["targets"] or v.netuids!=self.m10["netpol_uids"] or v.kong_info!=self.m10["kong"] or v.dns_info!=self.m10["dns"]:return False,"Gate 10 live identities or policies changed"
        for ns,name in PROBES.values():
            for kind in ("pod","sa"):
                if self.kt("get",kind,name,"-n",ns,"--ignore-not-found","-o","name"):return False,"Clean Gate 10 temporary probes first"
        for ns in PROTECTED:
            expected={p["uid"] for t in v.targets.values() for p in t["pods"] if p["namespace"]==ns}
            if {p["metadata"]["uid"] for p in self.kj("get","pods","-n",ns,"-o","json")["items"]}!=expected:return False,"Unexpected protected Pod"
        return True,"Accepted protected runtime and twelve NetworkPolicies intact"
    def no_service(self):
        for k in ("svc","ingress"):
            if self.kj("get",k,"-n",OBS,"-o","json")["items"]:return False,"Observability namespace must have no Service or Ingress"
        return True,"Observer has no network listener or public Service"
    def namespace_inventory(self):
        deployments=self.kj("get","deploy","-n",OBS,"-o","json")["items"]
        expected=set() if self.phase=="preflight" else {NAME}
        if {x["metadata"]["name"] for x in deployments}!=expected:return False,"Unapproved observability deployment"
        return True,"Dedicated observer namespace"
    def inventory(self):
        for o in self.objects.values():
            m=o["metadata"]
            if self.kt("get",o["kind"].lower(),m["name"],"-n",m["namespace"],"--ignore-not-found","-o","name"):return False,"New resource name occupied"
        if self.kj("get","pods","-n",OBS,"-o","json")["items"]:return False,"Unexpected observability Pod"
        return True,"Reviewed objects absent"
    def live_objects(self):
        self.ids={}
        for name,o in self.objects.items():
            m=o["metadata"];actual=self.kj("get",o["kind"].lower(),m["name"],"-n",m["namespace"],"-o","json")
            uid=g4.object_uid(actual,o);self.ids[m["namespace"]+"/"+o["kind"]+"/"+m["name"]]=uid
            for k in ("rules","roleRef","subjects","immutable","data","automountServiceAccountToken"):
                if k in o and actual.get(k)!=o[k]:return False,"Observer object differs from review"
            if o["kind"]=="ServiceAccount" and (actual.get("secrets") or actual.get("imagePullSecrets")):return False,"Unexpected SA Secrets"
            if o["kind"]=="PersistentVolumeClaim":
                self.pvc_uid=uid
                if not g4.subset(actual["spec"],o["spec"]) or actual["status"]["phase"]!="Bound" or not actual["spec"].get("volumeName"):return False,"PVC not bound or differs"
            if o["kind"]=="Deployment":
                sp=actual["spec"];ex=o["spec"];st=actual["status"]
                if sp["replicas"]!=1 or sp["strategy"]["type"]!="Recreate" or sp["selector"]!=ex["selector"] or not g4.subset(sp["template"]["metadata"],ex["template"]["metadata"]) or not observer_pod_matches(sp["template"]["spec"],ex["template"]["spec"]) or st.get("readyReplicas")!=1 or st.get("updatedReplicas")!=1 or st.get("observedGeneration",0)<actual["metadata"]["generation"]:return False,"Deployment not reviewed/ready"
                dep_uid=uid;template=ex["template"]
        pods=self.kj("get","pods","-n",OBS,"-o","json")["items"]
        if len(pods)!=1:return False,"Exactly one observer writer required"
        p=pods[0];m=p["metadata"];self.pod_uid=m["uid"];self.pod_name=m["name"]
        if not probe.canonical_uuid(self.pod_uid) or m.get("deletionTimestamp") or not observer_pod_matches(p["spec"],template["spec"]) or not g4.subset(m,template["metadata"]) or p["status"]["phase"]!="Running" or not any(x.get("type")=="Ready" and x.get("status")=="True" for x in p["status"]["conditions"]) or any(x.get("restartCount",0) for x in p["status"]["containerStatuses"]):return False,"Unexpected live observer Pod"
        rsrefs=[r for r in m.get("ownerReferences",[]) if r.get("kind")=="ReplicaSet" and r.get("controller") is True]
        if len(rsrefs)!=1:return False,"Unexpected observer owner"
        rs=self.kj("get","rs",rsrefs[0]["name"],"-n",OBS,"-o","json")
        if rs["metadata"]["uid"]!=rsrefs[0]["uid"] or not any(x.get("uid")==dep_uid and x.get("kind")=="Deployment" and x.get("controller") is True for x in rs["metadata"]["ownerReferences"]):return False,"Observer owner mismatch"
        if self.phase=="final" and (self.hist[0]["ids"]!=self.ids or self.hist[0]["pod_uid"]==self.pod_uid or self.hist[0]["pvc_uid"]!=self.pvc_uid):return False,"Recovery did not replace Pod while preserving owned resources"
        return True,"One hardened observer, exact RBAC/config, bound PVC"
    def can_i(self,ns,verb,resource,expected,sub=None):
        cmd=[*self.kube("auth","can-i",verb,resource),"--as=system:serviceaccount:"+OBS+":"+NAME,"--as-group=system:serviceaccounts","--as-group=system:serviceaccounts:"+OBS,"--as-group=system:authenticated"]
        if ns:cmd.extend(["-n",ns])
        if sub:cmd.append("--subresource="+sub)
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=30)
        if p.stdout.strip() not in ("yes","no") or p.returncode not in (0,1):raise g1.CheckError("Authorization review unavailable; instructor impersonation required")
        return (p.stdout.strip()=="yes")==expected and p.returncode==(0 if expected else 1)
    def rbac(self):
        for t in self.config.targets:
            target="pods/"+t.pod
            for verb,res,allow,sub in (("get",target,True,None),("get",target,True,"log"),("get","pods/gate11-not-approved",False,"log"),("list","pods",False,None),("get","secrets",False,None),("create",target,False,"exec"),("create",target,False,"portforward"),("create","pods",False,None),("patch","deployments",False,None),("patch","networkpolicies",False,None),("delete",target,False,None)):
                if not self.can_i(t.namespace,verb,res,allow,sub):return False,"Unexpected effective observer RBAC"
        for ns in ("policy-system","kube-system",OBS):
            if not self.can_i(ns,"list","pods",False) or not self.can_i(ns,"get","secrets",False):return False,"Unexpected cross-namespace permission"
        if not self.can_i(None,"list","nodes",False):return False,"Unexpected cluster-wide permission"
        return True,"Exact log-reader access, sampled negative effective permissions"
    def read_snapshot(self):
        raw=self.kt("exec","-n",OBS,self.pod_name,"-c","observer","--","cat","/evidence/snapshot.json")
        p,events=decode_snapshot(raw,self.config)
        self.snapshot_raw=raw;self.payload=p;self.events=events
        return p,events
    def initial_snapshot(self):
        p,e=self.read_snapshot()
        return len([x for x in e if x.origin=="accepted"])==24,"Fresh healthy collection, verified 24 prior observations"
    def replay(self):
        v=self.v.v
        key=cred3.read_key(self.a.new_credentials/(CHOPPER+".json"))
        keys={"chopper":key};ctx=ssl.create_default_context(cafile=str(g3c.ca_path(v.p3)));ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        cases=[("chopper-falcon-read","chopper","falcon","read","GET","/falcon/read","normal",200,True),("chopper-lindworm-read","chopper","lindworm","read","GET","/lindworm/read","normal",200,True),("chopper-lindworm-write","chopper","lindworm","write","POST","/lindworm/write","normal",403,True),("chopper-falcon-delete","chopper","falcon","delete","DELETE","/falcon/delete","normal",403,True),("chopper-forged-admin","chopper","lindworm","write","POST","/lindworm/write","spoof",403,True)]
        before=v.snapshot()
        with g3v.port_forward(v.gw):
            for case in cases:
                self.rows.append(v9.edge.execute(v.p3["hostname"],v.p3["local_https_port"],ctx,case,keys,None))
        after=v.snapshot()
        self.matches=v9.correlate(self.rows,v9.delta(before["pep"],after["pep"]),[e for r in v.backends for e in v9.delta(before[r],after[r])],v.backends,v.revision)
        return self.matches==2 and len(self.rows)==5,"Five controlled Chopper requests; two independent receipts, three denials"
    def correlation(self):
        deadline=time.monotonic()+90
        while time.monotonic()<deadline:
            p,events=self.read_snapshot()
            if verify_replay(p,events,self.rows):
                bad={"policy_drift","backend_unknown","correlation_gap","unexpected_execution","decision_conflict"}
                if any(f["origin"]=="live" and f["code"] in bad for f in p["findings"]):return False,"Unexpected live correlation findings"
                return True,"Live trace IDs, PEP/receipt IDs and deterministic findings match independent replay evidence"
            time.sleep(5)
        return False,"Collector did not reconstruct every replay trace"
    def recover(self):
        # Read previously accepted bytes, not a mutable dashboard or new run ID.
        m=self.hist[0];old=verify_snapshot((self.a.evidence_dir/m["run_id"]/"observer-snapshot.json").read_text())
        if old["store_id"]!=m["store_id"] or self.payload["store_id"]!=old["store_id"]:return False,"Durable store identity changed"
        prior={(r["observation"]["origin"],r["observation"]["event_id"]):r["sha256"] for r in old["events"]}
        now={(e.origin,e.event_id):e.hash for e in self.events}
        return all(now.get(k)==h for k,h in prior.items()),"Replacement observer retained original store ID and every accepted observation"
    def stable(self):
        before=(copy.deepcopy(self.ids),self.pod_uid,self.pvc_uid)
        for fn in (self.protected,self.live_objects,self.no_service):
            ok,msg=fn()
            if not ok:return ok,msg
        return before==(self.ids,self.pod_uid,self.pvc_uid),"Stable collector and protected runtime throughout replay"
    def run(self):
        checks=[("Accepted chain",self.prior),("Local tests",self.local),("CLI and context",lambda:(all(shutil.which(s) for s in ("kubectl","gcloud")) and self.context_matches()[0],"Required CLIs and approved context")),("Cluster and storage",self.foundation),("Gate 10 isolation preserved",self.protected),("No Service or Ingress",self.no_service),("Dedicated namespace",self.namespace_inventory),("Safe observer design",lambda:(len(self.objects)==10,"Ten reviewed objects, no new protected traffic rules"))]
        if self.phase=="preflight":checks.append(("Unused resource names",self.inventory))
        else:
            checks.extend([("Observer and PVC exact state",self.live_objects),("Effective read-only RBAC",self.rbac),("Fresh snapshot",self.initial_snapshot),("Controlled Chopper replay",self.replay),("Correlated proof and stability",lambda:self.combine(self.correlation,self.stable))])
            if self.phase=="final":checks.append(("PVC restart recovery",self.recover))
        for i,(title,fn) in enumerate(checks,1):
            if self.phase!="preflight" and i>=9:i+=1
            if not self.check(f"G11-{i:02}",title,"TM-016 TM-021 TM-031",fn):return
        self.add("G11-M01","Human review","TM-021 TM-031","REVIEW","Review collection completeness, key/token RBAC, storage and API egress, synthetic evidence separation, optional AI non-authority and SpeechOPS.",False)
    def combine(self,*fns):
        for fn in fns:
            ok,msg=fn()
            if not ok:return ok,msg
        return True,"Required checks passed"
def report(v):
    run=f"gate11-{v.lab['lab_id']}-{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"
    out=v.a.evidence_dir/run;out.mkdir(parents=True,exist_ok=False)
    rs=[asdict(x) for x in v.results];mand=[r for r in rs if r["mandatory"]]
    status="FAIL" if any(r["status"]=="FAIL" for r in mand) else "PASS" if required(v.phase)<={r["check_id"] for r in mand if r["status"]=="PASS"} and all(r["status"]=="PASS" for r in mand) else "INCONCLUSIVE"
    meta={"run_id":run,"gate":"11","phase":v.phase,"jira_epic":"KONG-12","lab_id":v.lab["lab_id"],"timestamp":g1.utc(),"previous_run":v.a.previous_run,"plan":getattr(v,"plan",None),"ids":v.ids,"pod_uid":v.pod_uid,"pvc_uid":v.pvc_uid,"store_id":v.payload["store_id"] if v.payload else None,"event_count":len(v.events),"replay_count":len(v.rows),"matched_backend_receipts":v.matches,"manual_signoff_required":True}
    (out/"run-metadata.json").write_text(json.dumps(meta,indent=2)+"\n");(out/"gate-results.json").write_text(json.dumps({"status":status,"checks":rs,"manual_signoff_required":True},indent=2)+"\n")
    (out/"gate-report.md").write_text(f"# Gate 11 {v.phase}\n\nAutomated: **{status}**\n\n| Check | Status | Detail |\n|---|---|---|\n"+"\n".join(f"|{r['check_id']}|{r['status']}|{r['detail']}|" for r in rs)+"\n")
    (out/"observer-snapshot.json").write_text((v.snapshot_raw or "{}")+"\n");(out/"sanitized-events.jsonl").write_text("".join(json.dumps(r,separators=(",",":"))+"\n" for r in v.rows))
    suite=ET.Element("testsuite",name="gate11",tests=str(len(rs)))
    for r in rs:
        t=ET.SubElement(suite,"testcase",name=r["check_id"])
        if r["status"]!="PASS":ET.SubElement(t,{"FAIL":"failure","INCONCLUSIVE":"error","REVIEW":"skipped"}[r["status"]],message=r["detail"])
    ET.ElementTree(suite).write(out/"junit.xml",encoding="utf-8",xml_declaration=True)
    (out/"sha256-manifest.txt").write_text("".join(f"{sha((out/n).read_bytes())}  {n}\n" for n in sorted(FILES11)))
    print("Automated",status,"evidence:",out);return {"PASS":0,"FAIL":1,"INCONCLUSIVE":2}[status]
def main():
    p=argparse.ArgumentParser(description=__doc__);args11(p);p.add_argument("--phase",required=True,choices=PHASES);p.add_argument("--previous-run");a=p.parse_args()
    try:v=Gate11(a,configs11(a))
    except (OSError,ValueError,TypeError,g1.ConfigError):print("Invalid reviewed config",file=sys.stderr);return 2
    try:v.run()
    except (OSError,ValueError,TypeError,KeyError,AttributeError,g1.CheckError,subprocess.TimeoutExpired,http.client.HTTPException):v.add("G11-ERR","Validation error","TM-031","INCONCLUSIVE","Validation stopped safely; inspect locally.")
    return report(v)
if __name__=="__main__":sys.exit(main())
