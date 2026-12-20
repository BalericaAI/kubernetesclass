"""Read-only Gate 09 validation: reviewed cutover, mTLS, actual edge, evidence."""
from common9 import *
import base64,datetime as dt,http.client,ssl,shutil,subprocess
from types import SimpleNamespace
from dataclasses import asdict
import xml.etree.ElementTree as ET
from certificates import verify
from pep.telemetry import Event
from pep.schemas import BackendReceipt
sys.path.insert(0,str(ROOT/"tests/integration"))
sys.path.insert(0,str(ROOT/"apps/pep"))
import gate09_edge_probe as edge
r9=module("gate09_renderer",Path(__file__).with_name("render.py"))
PHASES=("preflight","baseline","final")
def required(phase):
    return {f"G09-{n:02}" for n in range(1,14)}|({"G09-14"} if phase=="preflight" else {"G09-15","G09-16","G09-17","G09-18"})

def structured(raw,model,source):
    if len(raw.encode())>=510000:raise g1.CheckError("Log capture too large; absence cannot be established")
    out={}
    for line in raw.splitlines():
        if not line.startswith("{"):continue
        d=model.model_validate_json(line,strict=True)
        if d.source!=source or d.event_id in out:raise g1.CheckError("Unexpected log record")
        out[d.event_id]=d
    return out
def delta(before,after):
    if any(after.get(k)!=v for k,v in before.items()):raise g1.CheckError("Logs changed or truncated")
    return [v for k,v in after.items() if k not in before]
def correlate(rows,events,receipts,backends,revision):
    targets={r["trace_id"]:r for r in rows if r["trace_id"]}
    if len(targets)!=sum(r["trace_id"] is not None for r in rows):raise g1.CheckError("Duplicate trace")
    grouped={t:[] for t in targets}
    for e in events:
        if e.trace_id not in grouped:raise g1.CheckError("Unaccounted PEP event during isolated window")
        grouped[e.trace_id].append(e)
    seen=set()
    for rec in receipts:
        row=targets.get(rec.trace_id)
        if not row or row["status"]!=200 or rec.trace_id in seen or (rec.event_id,rec.resource,rec.operation,rec.backend_instance,rec.simulated,rec.effect)!=(row["backend_event_id"],row["resource"],row["operation"],backends[rec.resource]["uid"],row["operation"] in ("write","restart","delete"),"none") or rec.backend_instance!=row["backend_instance"]:raise g1.CheckError("Unexpected independent backend execution")
        seen.add(rec.trace_id)
    for t,r in targets.items():
        s=r["status"]; es=grouped[t]
        if s in (200,403):
            expected=[("authorization_decision","allow","explicit_allow",None),("execution_outcome",None,"backend_success",200)] if s==200 else [("authorization_decision","deny","scope_denied",403)]
            if [(e.event_type,e.decision,e.reason_code,e.http_status) for e in es]!=expected or any((e.principal,e.resource,e.operation,e.policy_revision)!=(r["principal"],r["resource"],r["operation"],revision) for e in es):raise g1.CheckError("Authorization evidence mismatch")
            if s==200 and (es[1].backend_event_id!=r["backend_event_id"] or es[1].execution_outcome!="success"):raise g1.CheckError("Execution evidence mismatch")
        elif len(es)!=1 or (es[0].event_type,es[0].http_status,es[0].reason_code)!=("request_rejected",s,{400:"unexpected_query",404:"route_not_found",405:"method_not_allowed"}[s]) or es[0].backend_event_id is not None:raise g1.CheckError("Rejection evidence mismatch")
        r["pep_event_ids"]=[e.event_id for e in es]
    if seen!={t for t,r in targets.items() if r["status"]==200}:raise g1.CheckError("Missing independent backend receipt")
    return len(seen)

class Gate09(g1.Validator):
    def __init__(self,a,configs):
        self.a=a;self.configs=configs
        lab,self.p2,self.p3,self.c4,self.c5,self.c6,self.c7,self.c8,self.c9=configs
        super().__init__(lab,a.phase);self.rows=[];self.matches=0;self.history=[];self.ids={};self.backends={};self.opa={};self.replicas={};self.pep={};self.revision=None
    def prior(self):
        self.objects,self.plan,prior=r9.get_objects(self.a,self.configs)
        self.old,self.raw,self.rel,self.new,self.m8,self.m3,self.runs=prior;self.revision=self.rel["revision"]
        if json.loads((self.a.gate09_output/"plan.json").read_text())!=self.plan or any(json.loads((self.a.gate09_output/n).read_text())!=o for n,o in self.objects.items()):raise g1.CheckError("Rendered plan changed")
        ref=self.a.previous_run
        for phase in reversed(PHASES[:PHASES.index(self.phase)]):
            if not isinstance(ref,str) or not ref.startswith("gate09-"+self.cfg["lab_id"]+"-"):raise g1.CheckError("Missing previous accepted run")
            m=verify_run(self.a.evidence_dir,ref,FILES9,required(phase))
            if m.get("plan")!=self.plan or m.get("phase")!=phase or m.get("gate")!="09" or m.get("lab_id")!=self.cfg["lab_id"]:raise g1.CheckError("Previous phase mismatch")
            if phase=="baseline" and (m.get("case_count")!=len(edge.cases()) or m.get("matched_backend_receipts")!=18):raise g1.CheckError("Baseline proof incomplete")
            self.history.append(m);ref=m.get("previous_run")
        if ref is not None:raise g1.CheckError("Unexpected earlier phase")
        return True,"Accepted Gate 08 chain, certificates and unchanged rendered plan"
    def local(self):
        p=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests/unit","-p","test_gate09_*.py"],cwd=ROOT,capture_output=True,text=True,timeout=120)
        return p.returncode==0 and "Ran 0 tests" not in p.stderr and "skipped=" not in p.stderr,"Local mTLS and evidence contract tests"
    def namespaces(self):
        orig=gate01_metadata(self.a.evidence_dir,self.cfg,self.p2)["namespace_uids"]
        return all(self.namespace(n)[0] and self.namespace_uids[n]==orig[n] for n in ("ops","policy-system","falcon","lindworm","security-testing")),"Approved namespace identities"
    def gateway(self):
        self.gw=g3v.Gate03(self.cfg,self.p2,self.p3,self.phase,self.a.evidence_dir,self.a.credentials,None)
        ok,msg=self.gw.internal_proxy()
        if not ok:return ok,msg
        self.ids["gateway"]=self.gw.proxy_uid
        if any(h["ids"]["gateway"]!=self.gw.proxy_uid for h in self.history):return False,"Gateway Pod changed"
        return True,msg
    def protected_runtime(self):
        b=g2.Gate02(self.cfg,self.p2,self.phase,self.a.evidence_dir,None,None)
        for r in ("falcon","lindworm"):
            ok,msg=b.live_backend(r)
            if not ok:return ok,msg
            obj=b.kj("get","pod",b.backends[r]["name"],"-n",r,"-o","json")
            if any(x.get("restartCount",0)!=0 for x in obj["status"]["containerStatuses"]):return False,"Backend restarted"
        self.backends=b.backends
        if self.backends!=self.m8["backends"]:return False,"Backend differs from accepted Gate 08"
        v=g4.Gate04(self.cfg,self.p2,self.p3,self.c4,self.phase,self.a.evidence_dir,self.a.token,Path("unused"),Path("unused"),None,self.a.opa_cli)
        v.release,v.raw=self.rel,self.new;v.objects=g4.renderer.runtime_objects(self.cfg,self.c4,self.rel,self.new)
        for fn in (v.live_runtime,v.ready_replicas,v.exposure):
            ok,msg=fn()
            if not ok:return ok,msg
        self.opa=v.object_uids;self.replicas=v.replica_uids
        if self.opa!=self.m8["opa"] or self.replicas!=self.m8["replicas"]:return False,"OPA identity changed since accepted Gate 08"
        return True,"Approved OPA release, two replicas and original backends"
    def pep_check(self):
        old=v8.r8.objects8(self.cfg,self.p2,self.c4,self.c7,self.c8,self.old,self.rel,self.new,self.runs)
        base=g7.r7.objects7(self.cfg,self.p2,self.c7,self.old,str(uuid.uuid4()))
        exp=old["pep-deployment.yaml"] if self.phase=="preflight" else self.objects["pep-deployment.yaml"]
        d=self.kj("get","deployment",PEP_DEPLOY,"-n","ops","-o","json");s=self.kj("get","svc",PEP_SVC,"-n","ops","-o","json");sa=self.kj("get","sa",PEP_SA,"-n","ops","-o","json")
        self.pep={k:g4.object_uid(o,e) for k,o,e in (("deployment",d,exp),("service",s,base["pep-service.yaml"]),("serviceaccount",sa,base["pep-sa.yaml"]))}
        if any(self.pep[k]!=self.m8["pep"][k] for k in self.pep) or sa.get("automountServiceAccountToken") is not False:return False,"PEP resources changed"
        ds=d["spec"]; es=exp["spec"]
        if ds["replicas"]!=1 or ds["selector"]!=es["selector"] or ds["strategy"]["type"]!="Recreate" or not g4.subset(ds["template"]["metadata"],es["template"]["metadata"]) or not g4.safe_pod(ds["template"]["spec"],es["template"]["spec"]) or d["status"].get("readyReplicas")!=1 or d["status"].get("updatedReplicas")!=1 or d["status"].get("observedGeneration",0)<d["metadata"]["generation"]:return False,"PEP not approved/ready"
        if not g4.subset(s["spec"],base["pep-service.yaml"]["spec"]) or s["spec"].get("externalIPs") or any(x.get("nodePort") for x in s["spec"]["ports"]):return False,"PEP Service changed"
        for extra in self.kj("get","svc","-n","ops","-o","json")["items"]:
            sel=extra["spec"].get("selector",{})
            if extra["metadata"]["name"]!=PEP_SVC and sel and all(es["template"]["metadata"]["labels"].get(k)==v for k,v in sel.items()):return False,"Alternate Service selects PEP"
        annotations={k:v for k,v in s["metadata"].get("annotations",{}).items() if k.startswith("konghq.com/")}
        if annotations!=({} if self.phase=="preflight" else self.objects["pep-service.yaml"]["metadata"]["annotations"]):return False,"Unexpected Kong Service settings"
        selector=",".join(f"{k}={v}" for k,v in es["template"]["metadata"]["labels"].items())
        pods=self.kj("get","pods","-n","ops","-l",selector,"-o","json")["items"]
        if len(pods)!=1:return False,"Expected one PEP"
        p=pods[0];self.pep["pod"]=p["metadata"]["uid"];self.pep_name=p["metadata"]["name"]
        if not g4.safe_pod(p["spec"],es["template"]["spec"]) or not g4.subset(p["metadata"],es["template"]["metadata"]) or not any(x.get("type")=="Ready" and x.get("status")=="True" for x in p["status"]["conditions"]) or any(x.get("restartCount",0)!=0 for x in p["status"]["containerStatuses"]):return False,"Unexpected PEP Pod"
        owners=[x for x in p["metadata"].get("ownerReferences",[]) if x.get("kind")=="ReplicaSet" and x.get("controller") is True]
        if len(owners)!=1:return False,"PEP ReplicaSet owner missing"
        rs=self.kj("get","rs",owners[0]["name"],"-n","ops","-o","json")
        if rs["metadata"]["uid"]!=owners[0]["uid"] or not any(x.get("kind")=="Deployment" and x.get("uid")==self.pep["deployment"] and x.get("controller") is True for x in rs["metadata"].get("ownerReferences",[])):return False,"PEP owner incorrect"
        slices=self.kj("get","endpointslices","-n","ops","-l","kubernetes.io/service-name="+PEP_SVC,"-o","json")["items"]
        if not any(slices) or {e.get("targetRef",{}).get("uid") for s in slices for e in s.get("endpoints",[]) if e.get("conditions",{}).get("ready") is True}!={self.pep["pod"]}:return False,"PEP endpoint differs"
        if (self.pep["pod"]==self.m8["pep"]["pod"])!=(self.phase=="preflight") or any(h["pep"]!=self.pep for h in self.history if h["phase"]!="preflight"):return False,"Unexpected PEP Pod transition"
        return True,"PEP mode, hardened spec, owner and endpoint match"
    def live(self,obj):
        kind,ns,name=g3c.object_id(obj)
        actual=self.kj("get",kind,name,"-n",ns,"-o","json")
        uid=g4.object_uid(actual,obj);ident=ns+"/"+kind+"/"+name
        if ident in self.m3["object_uids"] and uid!=self.m3["object_uids"][ident]:raise g1.CheckError("Original edge object replaced")
        if any(h["ids"].get(ident,uid)!=uid for h in self.history):raise g1.CheckError("Edge object replaced between phases")
        self.ids[ident]=uid
        if not g4.subset(actual["metadata"],obj["metadata"]):raise g1.CheckError("Edge metadata mismatch")
        if any(k.startswith("konghq.com/") and k not in obj["metadata"].get("annotations",{}) for k in actual["metadata"].get("annotations",{})):raise g1.CheckError("Unexpected Kong annotation")
        for k in ("spec","username","credentials","plugin","config","data","immutable"):
            if k in obj and actual.get(k)!=obj[k]:raise g1.CheckError("Edge object contract mismatch")
        if kind=="kongplugin" and (any(actual.get(k) for k in ("configFrom","configPatches","disabled","ordering","ordered")) or actual["metadata"].get("labels",{}).get("global")=="true"):raise g1.CheckError("Unexpected plugin behavior")
        if kind=="kongconsumer" and actual.get("custom_id"):raise g1.CheckError("Unexpected consumer custom identity")
        return uid
    def routes(self):
        legacy=[o for o in g3c.route_objects(self.cfg,self.p3) if o["kind"]=="Ingress" and o["metadata"]["namespace"] in ("falcon","lindworm")]
        if self.phase=="preflight":
            for o in legacy:self.live(o)
        else:
            for o in legacy:
                if self.kt("get","ingress",o["metadata"]["name"],"-n",o["metadata"]["namespace"],"--ignore-not-found","-o","name"):return False,"Legacy direct routes still exist"
            for f in ("target-ingress.yaml","key-auth.yaml","server-ca.yaml"):self.live(self.objects[f])
        allowed={(o["metadata"]["namespace"],o["metadata"]["name"]) for o in legacy} if self.phase=="preflight" else {("ops",INGRESS)}
        for i in self.kj("get","ingress","-A","-o","json")["items"]:
            spec=i["spec"];ns=i["metadata"]["namespace"];name=i["metadata"]["name"]
            if (ns,name) in allowed:continue
            if spec.get("defaultBackend") or any(not r.get("host") or r["host"]==self.p3["hostname"] or (r["host"].startswith("*.") and self.p3["hostname"].endswith(r["host"][1:])) or any(p.get("backend",{}).get("service",{}).get("name") in ("falcon-service","lindworm-service",PEP_SVC) for p in r.get("http",{}).get("paths",[])) for r in spec.get("rules",[])):return False,"Conflicting or bypass Ingress"
        return True,"Expected route inventory only; non-Ingress paths require human review"
    def consumers(self):
        ex=g3c.consumer_objects(self.cfg,self.p3,True)
        if self.phase!="preflight":ex.append(self.objects["chopper-consumer.yaml"])
        if self.phase=="final":
            for o in ex:
                if o["username"]=="chewbacca":o["credentials"]=[NEWKEY]
        for o in ex:self.live(o)
        consumers=self.kj("get","kongconsumers","-A","-o","json")["items"]
        for u in USERS:
            actual=[i for i in consumers if i.get("username")==u]
            if len(actual)!=(0 if u=="chopper" and self.phase=="preflight" else 1):return False,"Ambiguous consumer identity"
        return True,"Unique consumers and exact active credential references"
    def inventory(self):
        for k,n,ns in (("secret",TLS9,"ops"),("secret",CLIENT9,"ops"),("secret",EDGE9,"ops"),("configmap",CA9,"ops"),("kongplugin",PLUGIN9,"ops"),("ingress",INGRESS,"ops"),("kongconsumer","gate09-chopper","security-testing"),("secret",CHOPPER,"security-testing"),("secret",NEWKEY,"security-testing")):
            if self.kt("get",k,n,"-n",ns,"--ignore-not-found","-o","name"):return False,"Gate 09 name occupied"
        for n in ("gate08-authz-baseline","gate08-authz-outage","gate08-authz-recovery"):
            if self.kt("get","pod",n,"-n","ops","--ignore-not-found","-o","name"):return False,"Gate 08 probe cleanup incomplete"
        if self.kt("get","sa","gate08-authz","-n","ops","--ignore-not-found","-o","name"):return False,"Gate 08 probe SA cleanup incomplete"
        v=v8.Gate08(self.a,*self.configs[:-1]);ok,msg=v.secret8()
        return (ok,"New resource names free and OPA credential approved" if ok else msg)
    def tls(self):
        td=tls_dir(self.c9)
        for name,key,p in ((TLS9,"tls.crt",td/"server.crt"),(TLS9,"client-ca.crt",td/"client-ca.crt"),(CLIENT9,"tls.crt",td/"client.crt")):
            v=self.kt("get","secret",name,"-n","ops","-o","jsonpath={.data."+key.replace(".","\\.")+"}")
            if base64.b64decode(v,validate=True)!=p.read_bytes():return False,"TLS public certificate or CA mismatch"
        # Ensure original approved OPA secret and credential remain correct.
        v=v8.Gate08(self.a,*self.configs[:-1]);ok,msg=v.secret8()
        if not ok:return ok,msg
        return True,"Published public certs and approved OPA credential match"
    def direct_negative(self):
        before=self.snapshot()
        fake=SimpleNamespace(cfg={**self.cfg,"kong":{"namespace":"ops"}},gate_cfg={"local_https_port":self.c9["local_pep_port"]},proxy_name=self.pep_name,proxy_port=8080)
        with g3v.port_forward(fake):
            for plaintext in (False,True):
                c=http.client.HTTPConnection("127.0.0.1",self.c9["local_pep_port"],timeout=5) if plaintext else edge.TunnelHTTPS(self.c9["upstream_hostname"],self.c9["local_pep_port"],timeout=5,context=ssl.create_default_context(cafile=str(tls_dir(self.c9)/"server-ca.crt")))
                try:
                    c.request("GET","/falcon/read",headers={"X-Consumer-Username":"chewbacca","X-Consumer-ID":str(uuid.uuid4())})
                    c.getresponse()
                    return False,"Direct request unexpectedly received HTTP response"
                except ssl.SSLCertVerificationError: return False,"Direct probe could not verify server identity"
                except (ssl.SSLError,http.client.RemoteDisconnected,ConnectionResetError,BrokenPipeError):pass
                finally:c.close()
        after=self.snapshot()
        if any(delta(before[r],after[r]) for r in before):return False,"Unexpected execution or PEP event in direct rejection window"
        return True,"Direct plaintext and forged-header TLS without client cert both rejected"
    def snapshot(self):
        result={}
        def logs(p,ns):return self.kt("logs",p,"-n",ns,"--limit-bytes=524288")
        result["pep"]=structured(logs(self.pep_name,"ops"),Event,"pep")
        for r,b in self.backends.items():result[r]=structured(logs(b["name"],r),BackendReceipt,"backend")
        return result
    def edge_test(self):
        old=cred3.read_key(self.a.credentials/(g3c.credential_name("chewbacca",True)+".json"))
        keys={u:cred3.read_key(self.a.credentials/(g3c.credential_name(u,True)+".json")) for u in USERS if u!="chopper"}
        keys["chopper"]=cred3.read_key(self.a.new_credentials/(CHOPPER+".json"))
        new=cred3.read_key(self.a.new_credentials/(NEWKEY+".json"))
        if len({*keys.values(),new})!=5:raise g1.CheckError("Credentials must be unique")
        if self.phase=="final":keys["chewbacca"]=new
        ctx=ssl.create_default_context(cafile=str(g3c.ca_path(self.p3)));ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        before=self.snapshot()
        with g3v.port_forward(self.gw):
            for c in edge.cases(self.phase=="final"):
                try:self.rows.append(edge.execute(self.p3["hostname"],self.p3["local_https_port"],ctx,c,keys,old))
                except (ValueError,OSError,http.client.HTTPException):raise g1.CheckError("Edge case failed: "+c[0]) from None
        after=self.snapshot()
        self.matches=correlate(self.rows,delta(before["pep"],after["pep"]),[e for r in self.backends for e in delta(before[r],after[r])],self.backends,self.revision)
        return True,f"{len(self.rows)} real edge cases, {self.matches} independent backend receipts"
    def stable(self):
        before=(dict(self.ids),dict(self.pep),dict(self.backends),dict(self.opa),dict(self.replicas))
        for f in (self.gateway,self.protected_runtime,self.pep_check,self.routes,self.consumers,self.tls):
            ok,msg=f()
            if not ok:return ok,msg
        return before==(self.ids,self.pep,self.backends,self.opa,self.replicas),"Stable runtime and gateway objects during test window"
    def run(self):
        checks=[("Approved chain and plan",self.prior),("Local test suite",self.local),("CLI availability",lambda:(all(shutil.which(x) for x in ("kubectl","gcloud","openssl")),"Required CLIs")),("Context",self.context_matches),("API endpoint",self.local_endpoint),("GCP project",self.gcp_project),("GKE identity",lambda:self.cloud_identity(self.gke())),("Cluster identity",self.kube_identity),("Version",self.version),("Namespace UIDs",self.namespaces),("Private gateway",self.gateway),("Protected runtime",self.protected_runtime),("PEP contract",self.pep_check)]
        if self.phase=="preflight":checks.append(("Legacy routes, consumers and vacant names",lambda:self.combine(self.routes,self.consumers,self.inventory)))
        else:checks.extend([("Target routes and credential references",lambda:self.combine(self.routes,self.consumers)),("TLS material and direct rejection",lambda:self.combine(self.tls,self.direct_negative)),("Edge authorization and log proof",self.edge_test),("Stable runtime",self.stable)])
        for n,(title,fn) in enumerate(checks,1):
            if self.phase!="preflight" and n>=14:n+=1
            if not self.check(f"G09-{n:02}",title,"TM-001 TM-002 TM-004 TM-031",fn):return
        self.add("G09-M01","Instructor signoff","TM-004 TM-007","REVIEW","Verify KIC synchronization, actual TLS SNI, CA exclusivity, no alternate routing, isolation and SpeechOPS. Gate 10 remains mandatory.",False)
    def combine(self,*fns):
        for fn in fns:
            ok,msg=fn()
            if not ok:return ok,msg
        return True,"; ".join(fn.__name__ for fn in fns)+" passed"

def report(v):
    run=f"gate09-{v.cfg['lab_id']}-{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"
    out=v.a.evidence_dir/run;out.mkdir(parents=True,exist_ok=False)
    rows=[asdict(r) for r in v.results]; mandatory=[r for r in rows if r["mandatory"]]
    status="FAIL" if any(r["status"]=="FAIL" for r in mandatory) else "PASS" if required(v.phase)<={r["check_id"] for r in mandatory if r["status"]=="PASS"} and all(r["status"]=="PASS" for r in mandatory) else "INCONCLUSIVE"
    meta={"run_id":run,"gate":"09","phase":v.phase,"jira_epic":"KONG-10","lab_id":v.cfg["lab_id"],"timestamp":g1.utc(),"previous_run":v.a.previous_run,"plan":getattr(v,"plan",None),"ids":v.ids,"pep":v.pep,"backends":v.backends,"opa":v.opa,"replicas":v.replicas,"case_count":len(v.rows),"matched_backend_receipts":v.matches,"manual_signoff_required":True}
    (out/"run-metadata.json").write_text(json.dumps(meta,indent=2)+"\n");(out/"gate-results.json").write_text(json.dumps({"status":status,"checks":rows,"manual_signoff_required":True},indent=2)+"\n")
    (out/"gate-report.md").write_text(f"# Gate 09 {v.phase}\n\nAutomated: **{status}**\n\n| Check | Status | Detail |\n|---|---|---|\n"+"\n".join(f"|{r['check_id']}|{r['status']}|{r['detail']}|" for r in rows)+"\n")
    (out/"sanitized-events.jsonl").write_text("".join(json.dumps(x,separators=(",",":"))+"\n" for x in v.rows))
    suite=ET.Element("testsuite",name="gate09",tests=str(len(rows)))
    for r in rows:
        t=ET.SubElement(suite,"testcase",name=r["check_id"])
        if r["status"]!="PASS":ET.SubElement(t,{"FAIL":"failure","INCONCLUSIVE":"error","REVIEW":"skipped"}[r["status"]],message=r["detail"])
    ET.ElementTree(suite).write(out/"junit.xml",encoding="utf-8",xml_declaration=True)
    (out/"sha256-manifest.txt").write_text("".join(f"{sha((out/n).read_bytes())}  {n}\n" for n in sorted(FILES9)))
    print("Automated",status,"evidence:",out);return {"PASS":0,"FAIL":1,"INCONCLUSIVE":2}[status]
def main():
    p=argparse.ArgumentParser(description=__doc__);args9(p);p.add_argument("--phase",required=True,choices=PHASES);p.add_argument("--previous-run");p.add_argument("--new-credentials",type=Path,default=ROOT/"build/gate09-credentials");a=p.parse_args()
    try:v=Gate09(a,configs9(a))
    except (OSError,ValueError,TypeError,g1.ConfigError):print("Invalid reviewed config",file=sys.stderr);return 2
    try:v.run()
    except (OSError,ValueError,TypeError,KeyError,AttributeError,g1.CheckError,subprocess.TimeoutExpired,http.client.HTTPException):v.add("G09-ERR","Validation error","TM-031","INCONCLUSIVE","Validation safely stopped; inspect locally.")
    return report(v)
if __name__=="__main__":sys.exit(main())
