#!/usr/bin/env python3
"""Independent CNI baseline/final validation. No cluster object mutation by this runner."""
from common10 import *
import datetime as dt, http.client, ssl, subprocess, shutil
from dataclasses import asdict
import xml.etree.ElementTree as ET
PHASES=("preflight","baseline","final")
PROBE_SCRIPT=ROOT/"tests/network/gate10_probe.py"
OPA_SCRIPT=ROOT/"tests/network/gate10_opa_admin.py"
def required(phase):
    return {f"G10-{i:02}" for i in range(1,11)}|({"G10-11"} if phase=="preflight" else {"G10-12","G10-13","G10-14","G10-15","G10-16"})
def expected_addresses(dest,mode):
    if mode=="service":return [dest["service_ip"]]
    if mode=="pods":return [p["ip"] for p in dest["pods"]]
    if mode=="both":return [dest["service_ip"],*[p["ip"] for p in dest["pods"]]]
    raise ValueError("Invalid path mode")
def policy_spec_matches(actual,expected):
    # The API may omit an empty deny-only list (omitempty); no extra fields/rules.
    actual=copy.deepcopy(actual);expected=copy.deepcopy(expected)
    for direction in ("ingress","egress"):
        if direction in expected and expected[direction]==[] and direction not in actual:actual[direction]=[]
    return actual==expected
def judge(records,addresses,allow):
    if not isinstance(records,list) or len(records)!=2*len(addresses):raise g1.CheckError("Incomplete TCP probe output")
    wanted="connected" if allow else "timeout"
    ordered=[ip for ip in addresses for _ in range(2)]
    for rec,ip in zip(records,ordered):
        if not isinstance(rec,dict) or set(rec)!={"address","result"} or rec["address"]!=ip or rec["result"] not in ("connected","timeout","refused","other_error"):raise g1.CheckError("Malformed TCP result")
    # A refusal/routing error does not establish policy enforcement.
    if any(r["result"] in ("refused","other_error") for r in records):raise g1.CheckError("TCP refusal/error; cannot establish network policy enforcement")
    return all(r["result"]==wanted for r in records)
class Gate10(g1.Validator):
    def __init__(self,a,configs):
        self.a=a;self.configs=configs;self.c=configs[-1];self.lab=configs[0];self.p2=configs[1]
        super().__init__(self.lab,a.phase)
        self.rows=[];self.edge_rows=[];self.matches=0;self.history=[];self.targets={};self.sources={};self.netuids={};self.dns_info={};self.kong_info={}
    def prior(self):
        self.v,self.m9=accepted9(self.a,self.configs)
        self.pol=policies(self.lab,self.c);self.probes=probe_objects(self.lab,self.p2)
        self.plan=plan10(self.lab,self.c,self.m9,self.pol,self.probes)
        root=self.a.gate10_output
        if json.loads((root/"plan.json").read_text())!=self.plan:raise g1.CheckError("Reviewed plan differs")
        for folder,objects in (("policies",self.pol),("probes",self.probes)):
            if {p.name for p in (root/folder).iterdir()}!=set(objects):raise g1.CheckError("Unexpected manifest in reviewed folder")
            if any(json.loads((root/folder/f).read_text())!=obj for f,obj in objects.items()):raise g1.CheckError("Reviewed manifest changed")
        ref=self.a.previous_run
        for phase in reversed(PHASES[:PHASES.index(self.phase)]):
            if not isinstance(ref,str) or not ref.startswith("gate10-"+self.lab["lab_id"]+"-"):raise g1.CheckError("Missing accepted previous phase")
            m=verify_run(self.a.evidence_dir,ref,FILES10,required(phase))
            if m.get("plan")!=self.plan or m.get("gate")!="10" or m.get("phase")!=phase or m.get("lab_id")!=self.lab["lab_id"]:raise g1.CheckError("Previous evidence mismatches")
            if phase=="baseline" and (m.get("network_case_count")!=20 or m.get("tcp_blocked")!=0 or m.get("tcp_permitted")!=20 or m.get("edge_case_count")!=40 or m.get("matched_backend_receipts")!=18):raise g1.CheckError("Baseline did not prove all paths reachable")
            self.history.append(m);ref=m.get("previous_run")
        if ref is not None:raise g1.CheckError("Unexpected previous phase chain")
        return True,"Gate 09 final evidence, immutable plan and sequential phase chain verified"
    def local(self):
        p=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests/unit","-p","test_gate10_*.py"],cwd=ROOT,capture_output=True,text=True,timeout=60)
        return p.returncode==0 and "Ran 0 tests" not in p.stderr and "skipped=" not in p.stderr,"Local selector, matrix and validator tests"
    def foundation(self):
        cluster=self.gke()
        for fn in (self.cloud_identity,self.cni):
            ok,msg=fn(cluster)
            if not ok:return ok,msg
        if g1.get(cluster,"addonsConfig","dnsCacheConfig","enabled") is True or g1.get(cluster,"dnsConfig","clusterDns")=="CLOUD_DNS":return False,"Unsupported DNS mode; lab requires ordinary kube-dns"
        if not self.version()[0]:return False,"Version drift"
        ok,msg=self.v.namespaces()
        if not ok:return ok,msg
        for ns in (*PROTECTED,"security-testing",self.lab["kong"]["namespace"],"kube-system"):
            obj=self.kj("get","ns",ns,"-o","json");m=obj["metadata"]
            if m.get("labels",{}).get("kubernetes.io/metadata.name")!=ns:return False,"Namespace selector identity invalid"
            if ns in (*PROTECTED,"security-testing") and m["labels"].get("daneel.lab/id")!=self.lab["lab_id"]:return False,"Lab namespace label changed"
        return True,"Approved CNI configured, GKE identity/version/namespace labels unchanged"
    def runtime(self):
        # Reuse the exact Gate 09 protection checks rather than creating a second contract.
        self.v.ids={}
        for fn in (self.v.gateway,self.v.protected_runtime,self.v.pep_check,self.v.routes,self.v.consumers,self.v.tls):
            ok,msg=fn()
            if not ok:return ok,msg
        if any(getattr(self.v,k)!=self.m9[k] for k in ("ids","pep","opa","replicas","backends")):return False,"Gate 09 resource identities changed"
        return True,"Same accepted gateway, PEP, OPA, backends, routes and scoped trust"
    def pod(self,ns,name,uid=None):
        p=self.kj("get","pod",name,"-n",ns,"-o","json")
        m=p["metadata"];s=p["spec"];st=p["status"]
        if (uid is not None and m["uid"]!=uid) or not probe.canonical_uuid(m["uid"]) or m.get("deletionTimestamp") or any(s.get(x) for x in ("hostNetwork","hostPID","hostIPC","ephemeralContainers")) or st.get("phase")!="Running" or not any(x.get("type")=="Ready" and x.get("status")=="True" for x in st.get("conditions",[])) or any(x.get("restartCount",0)!=0 for x in st["containerStatuses"]):raise g1.CheckError("Pod changed, restarted or not Ready")
        ip=str(ipaddress.IPv4Address(st["podIP"]))
        if len(st.get("podIPs",[]))!=1 or st["podIPs"][0]["ip"]!=ip or ip==st.get("hostIP"):raise g1.CheckError("Require ordinary single-stack IPv4 Pod")
        return p,{"namespace":ns,"name":name,"uid":m["uid"],"ip":ip,"node":s["nodeName"]}
    def gateway_selector(self):
        ns=self.lab["kong"]["namespace"]; service=self.lab["kong"]["service"]
        svc=self.kj("get","svc",service,"-n",ns,"-o","json")
        sel=svc["spec"].get("selector")
        if sel!=self.c["kong_selector"]:return False,"Kong selector differs from reviewed Service"
        items=self.kj("get","pods","-n",ns,"-l",",".join(f"{k}={v}" for k,v in sorted(sel.items())),"-o","json")["items"]
        if len(items)!=1 or items[0]["metadata"]["uid"]!=self.v.gw.proxy_uid:return False,"Kong selector does not uniquely select approved gateway"
        p,desc=self.pod(ns,self.v.gw.proxy_name,self.v.gw.proxy_uid)
        owners=[x for x in p["metadata"].get("ownerReferences",[]) if x.get("controller") is True and x.get("kind")=="ReplicaSet"]
        if len(owners)!=1:return False,"Gateway owner missing"
        rs=self.kj("get","rs",owners[0]["name"],"-n",ns,"-o","json")
        ds=[x for x in rs["metadata"].get("ownerReferences",[]) if x.get("controller") is True and x.get("kind")=="Deployment" and x.get("name") in self.lab["kong"]["deployments"]]
        if rs["metadata"]["uid"]!=owners[0]["uid"] or len(ds)!=1:return False,"Gateway owner not approved"
        dep=self.kj("get","deploy",ds[0]["name"],"-n",ns,"-o","json")
        if dep["metadata"]["uid"]!=ds[0]["uid"] or not all(dep["spec"]["template"]["metadata"]["labels"].get(k)==v for k,v in sel.items()):return False,"Gateway Deployment identity mismatch"
        self.kong_info={**desc,"deployment_uid":ds[0]["uid"],"namespace_uid":self.kj("get","ns",ns,"-o","json")["metadata"]["uid"]}
        if any(h["kong"]!=self.kong_info for h in self.history):return False,"Kong identity/IP changed across phases"
        return True,"Exact live Kong selector, one ordinary proxy Pod, known controller"
    def discover(self):
        expected={"pep":{self.v.pep_name:self.v.pep["pod"]},"opa":self.v.replicas,**{r:{b["name"]:b["uid"]} for r,b in self.v.backends.items()}}
        self.targets={};self.sources={}
        for role,(ns,svcname,port) in TARGETS.items():
            svc=self.kj("get","svc",svcname,"-n",ns,"-o","json");sp=svc["spec"]
            ip=str(ipaddress.IPv4Address(sp["clusterIP"]))
            if sp.get("type")!="ClusterIP" or sp.get("selector")!=workload_labels(self.lab,role) or sp.get("externalIPs") or sp.get("clusterIPs",[ip])!=[ip] or len(sp["ports"])!=1 or sp["ports"][0]["port"]!=port:return False,"Target Service changed"
            ps=[]
            for name,uid in sorted(expected[role].items()):
                pod,p=self.pod(ns,name,uid)
                if not all(pod["metadata"]["labels"].get(k)==v for k,v in workload_labels(self.lab,role).items()):return False,"Target Pod selector changed"
                ps.append(p)
            slices=self.kj("get","endpointslices","-n",ns,"-l","kubernetes.io/service-name="+svcname,"-o","json")["items"]
            actual=set()
            for sl in slices:
                for e in sl.get("endpoints",[]):
                    if e.get("conditions",{}).get("ready") is True:
                        if e.get("conditions",{}).get("terminating") is True or len(e["addresses"])!=1:return False,"Unexpected endpoint"
                        actual.add((e["targetRef"]["uid"],e["addresses"][0]))
            if actual!={(p["uid"],p["ip"]) for p in ps}:return False,"Service endpoints differ from Pod IPs"
            self.targets[role]={"service_ip":ip,"service_uid":svc["metadata"]["uid"],"port":port,"pods":ps}
            if role!="opa":self.sources[role]=ps[0]
        for h in self.history:
            if h["targets"]!=self.targets:return False,"Service/Pod IP or UID changed since baseline"
        return True,"All approved Service IPs and Ready Pod endpoints mapped"
    def policy_inventory(self):
        expected={(o["metadata"]["namespace"],o["metadata"]["name"]):o for o in self.pol.values()}
        self.netuids={}
        for ns in PROTECTED:
            items=self.kj("get","networkpolicies","-n",ns,"-o","json")["items"]
            want={k for k in expected if k[0]==ns} if self.phase=="final" else set()
            if {(ns,i["metadata"]["name"]) for i in items}!=want:return False,"Unexpected or missing policy; never delete unowned policy"
            for obj in items:
                m=obj["metadata"];key=(ns,m["name"]);e=expected[key]
                if not g4.subset(m,e["metadata"]) or not policy_spec_matches(obj["spec"],e["spec"]) or not probe.canonical_uuid(m["uid"]):return False,"NetworkPolicy differs from reviewed spec"
                self.netuids["/".join(key)]=m["uid"]
        return True,"Exact policy inventory (no additive allow rules outside approved set)"
    def probes_check(self):
        for role,(ns,name) in PROBES.items():
            if self.phase=="preflight":
                for k in ("pod","sa"):
                    if self.kt("get",k,name,"-n",ns,"--ignore-not-found","-o","name"):return False,"Probe object name occupied"
                continue
            exp=self.probes[name+"-pod.yaml"];p,desc=self.pod(ns,name)
            sa=self.kj("get","sa",name,"-n",ns,"-o","json")
            if not g4.subset(sa["metadata"],self.probes[name+"-sa.yaml"]["metadata"]) or sa.get("automountServiceAccountToken") is not False or sa.get("secrets") or sa.get("imagePullSecrets"):return False,"Unexpected probe account"
            s=p["spec"];c=s["containers"][0]
            if not g4.subset(p["metadata"],exp["metadata"]) or not g4.subset(s,exp["spec"]) or s.get("volumes") or s.get("initContainers") or c.get("volumeMounts") or c.get("env") or c.get("envFrom") or c.get("args") or c.get("ports") or c.get("lifecycle") or c.get("stdin") or c.get("tty") or c["securityContext"].get("privileged") or c["securityContext"].get("capabilities",{}).get("add") or c["securityContext"].get("runAsUser",65532)!=65532:return False,"Unreviewed probe spec or credentials"
            desc["sa_uid"]=sa["metadata"]["uid"];self.sources[role]=desc
            for h in self.history:
                if h["phase"]!="preflight" and h["sources"].get(role)!=desc:return False,"Probe source replaced between phases"
        # Default deny applies to all Pods in these dedicated namespaces. Stop for other workloads.
        for ns in PROTECTED:
            want={p["uid"] for t in self.targets.values() for p in t["pods"] if p["namespace"]==ns}
            if self.phase!="preflight" and ns=="ops":want.add(self.sources["rogue-ops"]["uid"])
            items=self.kj("get","pods","-n",ns,"-o","json")["items"]
            if {i["metadata"]["uid"] for i in items}!=want:return False,"Unapproved Pods in protected namespace"
        return True,"Probe accounts tokenless, Pods hardened; dedicated namespaces contain only approved workloads"
    def dns(self):
        svc=self.kj("get","svc","kube-dns","-n","kube-system","-o","json");s=svc["spec"];ip=str(ipaddress.IPv4Address(s["clusterIP"]))
        if s.get("selector")!={"k8s-app":"kube-dns"} or not {("UDP",53),("TCP",53)}<={(p.get("protocol","TCP"),p["port"]) for p in s["ports"]}:return False,"Unsupported DNS Service or selector"
        items=self.kj("get","endpointslices","-n","kube-system","-l","kubernetes.io/service-name=kube-dns","-o","json")["items"]
        ready=[e for sl in items for e in sl.get("endpoints",[]) if e.get("conditions",{}).get("ready") is True]
        if not ready:return False,"DNS has no ready endpoints"
        for e in ready:
            ref=e["targetRef"]
            p=self.kj("get","pod",ref["name"],"-n","kube-system","-o","json")
            if ref["kind"]!="Pod" or p["metadata"]["uid"]!=ref["uid"] or p["metadata"]["labels"].get("k8s-app")!="kube-dns" or p["spec"].get("hostNetwork"):return False,"Unsupported DNS endpoint"
        self.dns_info={"service_uid":svc["metadata"]["uid"],"service_ip":ip}
        if any(h["dns"]!=self.dns_info for h in self.history):return False,"DNS Service changed"
        resolv=self.exec_python("pep","from pathlib import Path; print(Path('/etc/resolv.conf').read_text())",parse=False)
        names=[l.split()[1] for l in resolv.splitlines() if l.startswith("nameserver ")]
        return names==[ip],"PEP uses ordinary kube-dns ClusterIP; no NodeLocal/Cloud DNS assumed"
    def exec_python(self,role,script,*args,parse=True):
        p=self.sources[role]
        container="pep" if role=="pep" else "kingdoms" if role in ("falcon","lindworm") else "probe"
        raw=self.kt("exec","-n",p["namespace"],p["name"],"-c",container,"--","python","-c",script,*args)
        if len(raw)>65536:raise g1.CheckError("Probe output too large")
        return json.loads(raw) if parse else raw
    def preflight(self):
        return self.probes_check()
    def dns_and_admin(self):
        domain=self.lab["dns_target"].rstrip(".").removeprefix("kubernetes.default.svc.")
        expected={name+"."+ns+".svc."+domain:self.targets[role]["service_ip"] for role,(ns,name,port) in TARGETS.items() if role!="pep"}
        script="import socket,json,sys; print(json.dumps({h: sorted({x[4][0] for x in socket.getaddrinfo(h, None, socket.AF_INET, socket.SOCK_STREAM)}) for h in json.loads(sys.argv[1])}))"
        got=self.exec_python("pep",script,json.dumps(list(expected)))
        if got!={h:[ip] for h,ip in expected.items()}:return False,"PEP DNS does not resolve approved Service IPs"
        addresses=expected_addresses(self.targets["opa"],"both")
        a=self.exec_python("pep",OPA_SCRIPT.read_text(),json.dumps(addresses))
        if a!=[{"address":ip,"path":p,"status":401} for ip in addresses for p in ("/v1/policies","/v1/data","/metrics")]:return False,"OPA admin paths are not denied by scoped application credential"
        return True,"Required DNS resolves and OPA admin/data/metrics GETs denied at Service and both replicas"
    def edge(self):
        keys={u:cred3.read_key(self.a.credentials/(g3c.credential_name(u,True)+".json")) for u in ("darth-malgus","hk-47")}
        keys.update(chewbacca=cred3.read_key(self.a.new_credentials/(NEWKEY+".json")),chopper=cred3.read_key(self.a.new_credentials/(CHOPPER+".json")))
        if len(set(keys.values()))!=4:raise g1.CheckError("Distinct active keys required")
        v=self.v;ctx=ssl.create_default_context(cafile=str(g3c.ca_path(v.p3)));ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        before=v.snapshot();self.edge_rows=[]
        with g3v.port_forward(v.gw):
            for case in v9.edge.cases(False)[:40]:
                try:self.edge_rows.append(v9.edge.execute(v.p3["hostname"],v.p3["local_https_port"],ctx,case,keys,None))
                except (OSError,ValueError,http.client.HTTPException):raise g1.CheckError("Gateway regression failed: "+case[0]) from None
        after=v.snapshot()
        self.matches=v9.correlate(self.edge_rows,v9.delta(before["pep"],after["pep"]),[e for r in v.backends for e in v9.delta(before[r],after[r])],v.backends,v.revision)
        return len(self.edge_rows)==40 and self.matches==18
    def matrix(self):
        self.rows=[]
        # A01 is proved through real gateway application traffic, not port-forward into PEP.
        if not self.edge():return False,"Real edge regression failed"
        self.rows.append({"case_id":"A01","source":"kong","target":"pep","target_mode":"edge","expected":"allow","observed":"connected","attempts":[]})
        before=self.v.snapshot()
        for i,src,dst,mode,positive in cases10()[1:]:
            addrs=expected_addresses(self.targets[dst],mode)
            expect=positive or self.phase=="baseline"
            raw=self.exec_python(src,PROBE_SCRIPT.read_text(),json.dumps(addrs),str(self.targets[dst]["port"]))
            ok=judge(raw,addrs,expect)
            self.rows.append({"case_id":i,"source":src,"target":dst,"target_mode":mode,"expected":"allow" if expect else "block","observed":"connected" if all(r["result"]=="connected" for r in raw) else "timeout" if all(r["result"]=="timeout" for r in raw) else "mixed","attempts":raw})
            if not ok:return False,"Network path differs from expected: "+i
        # Confirm every backend/OPA endpoint still accepts permitted TCP after negatives.
        for _,src,dst,mode,_ in cases10()[1:4]:
            addrs=expected_addresses(self.targets[dst],mode)
            if not judge(self.exec_python(src,PROBE_SCRIPT.read_text(),json.dumps(addrs),str(self.targets[dst]["port"])),addrs,True):return False,"Positive control failed after negative probes"
        after=self.v.snapshot()
        if any(v9.delta(before[r],after[r]) for r in before):return False,"TCP-only probe window emitted unexpected application events"
        return True,f"20 network cases; {len(self.edge_rows)} authenticated operation tests, {self.matches} independent executions"
    def stable(self):
        before=copy.deepcopy((self.targets,self.sources,self.netuids,self.kong_info,self.dns_info))
        for fn in (self.runtime,self.gateway_selector,self.discover,self.policy_inventory,self.probes_check,self.dns,self.dns_and_admin):
            ok,msg=fn()
            if not ok:return ok,msg
        return before==(self.targets,self.sources,self.netuids,self.kong_info,self.dns_info),"Same service/Pod/policy identities before and after tests"
    def run(self):
        checks=[("Approved chain and immutable policy plan",self.prior),("Local tests",self.local),("CLI and approved context",lambda:self.combine(lambda:(all(shutil.which(s) for s in ("kubectl","gcloud")),"CLI availability"),self.context_matches)),("API TLS endpoint",self.local_endpoint),("GCP and cluster identity",lambda:self.combine(self.gcp_project,self.kube_identity,self.foundation)),("Accepted application runtime",self.runtime),("Kong precise selector",self.gateway_selector),("Target IPs and UIDs",self.discover),("Policy inventory",self.policy_inventory),("Standard DNS discovery",self.dns)]
        if self.phase=="preflight":checks.append(("Probe vacant names and dedicated namespaces",self.preflight))
        else:checks.extend([("Hardened probes and dedicated namespace inventory",self.probes_check),("DNS and OPA admin denial",self.dns_and_admin),("Independent connectivity and application matrix",self.matrix),("Stable runtime",self.stable),("Expected matrix total",lambda:(len(self.rows)==20 and sum(r["observed"]=="timeout" for r in self.rows)==(0 if self.phase=="baseline" else 16) and sum(r["observed"]=="connected" for r in self.rows)==(20 if self.phase=="baseline" else 4),"All logical paths accounted for"))])
        for i,(title,fn) in enumerate(checks,1):
            if self.phase!="preflight" and i>=11:i+=1
            if not self.check(f"G10-{i:02}",title,"TM-004 TM-007 TM-031",fn):return
        self.add("G10-M01","Human review","TM-004 TM-007","REVIEW","Review exclusive namespace and CNI, label mutation and exec permissions, node/hostNetwork exceptions, alternative APIs, DNS and SpeechOPS. No public exposure.",False)
    def combine(self,*fns):
        for fn in fns:
            ok,msg=fn()
            if not ok:return ok,msg
        return True,"All required checks passed"

def report(v):
    run=f"gate10-{v.lab['lab_id']}-{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"
    out=v.a.evidence_dir/run;out.mkdir(parents=True,exist_ok=False)
    rs=[asdict(x) for x in v.results];m=[r for r in rs if r["mandatory"]]
    status="FAIL" if any(r["status"]=="FAIL" for r in m) else "PASS" if required(v.phase)<={r["check_id"] for r in m if r["status"]=="PASS"} and all(r["status"]=="PASS" for r in m) else "INCONCLUSIVE"
    meta={"run_id":run,"gate":"10","phase":v.phase,"jira_epic":"KONG-11","lab_id":v.lab["lab_id"],"timestamp":g1.utc(),"previous_run":v.a.previous_run,"plan":getattr(v,"plan",None),"targets":v.targets,"sources":v.sources,"netpol_uids":v.netuids,"kong":v.kong_info,"dns":v.dns_info,"network_case_count":len(v.rows),"tcp_permitted":sum(r["observed"]=="connected" for r in v.rows),"tcp_blocked":sum(r["observed"]=="timeout" for r in v.rows),"edge_case_count":len(v.edge_rows),"matched_backend_receipts":v.matches,"manual_signoff_required":True}
    (out/"run-metadata.json").write_text(json.dumps(meta,indent=2)+"\n")
    (out/"gate-results.json").write_text(json.dumps({"status":status,"checks":rs,"manual_signoff_required":True},indent=2)+"\n")
    (out/"gate-report.md").write_text(f"# Gate 10 {v.phase}\n\nAutomated: **{status}**\n\n| Check | Status | Detail |\n|---|---|---|\n"+"\n".join(f"|{r['check_id']}|{r['status']}|{r['detail']}|" for r in rs)+"\n")
    (out/"sanitized-events.jsonl").write_text("".join(json.dumps({"kind":k,**r},separators=(",",":"))+"\n" for k,rows in (("network",v.rows),("edge",v.edge_rows)) for r in rows))
    suite=ET.Element("testsuite",name="gate10",tests=str(len(rs)))
    for r in rs:
        t=ET.SubElement(suite,"testcase",name=r["check_id"])
        if r["status"]!="PASS":ET.SubElement(t,{"FAIL":"failure","INCONCLUSIVE":"error","REVIEW":"skipped"}[r["status"]],message=r["detail"])
    ET.ElementTree(suite).write(out/"junit.xml",encoding="utf-8",xml_declaration=True)
    (out/"sha256-manifest.txt").write_text("".join(f"{sha((out/n).read_bytes())}  {n}\n" for n in sorted(FILES10)))
    print("Automated",status,"evidence:",out);return {"PASS":0,"FAIL":1,"INCONCLUSIVE":2}[status]
def main():
    p=argparse.ArgumentParser(description=__doc__);args10(p);p.add_argument("--phase",required=True,choices=PHASES);p.add_argument("--previous-run");a=p.parse_args()
    try:v=Gate10(a,configs10(a))
    except (OSError,ValueError,TypeError,g1.ConfigError):print("Invalid reviewed config",file=sys.stderr);return 2
    try:v.run()
    except (OSError,ValueError,TypeError,KeyError,AttributeError,g1.CheckError,subprocess.TimeoutExpired,http.client.HTTPException):v.add("G10-ERR","Validation error","TM-031","INCONCLUSIVE","Validation safely stopped; inspect locally.")
    return report(v)
if __name__=="__main__":sys.exit(main())
