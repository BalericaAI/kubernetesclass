#!/usr/bin/env python3
"""Independent, bounded, read-only cluster verifier (admission tests are server dry-run only)."""
import argparse, concurrent.futures, re, subprocess, uuid
from gate09_common import *
from network_probe import endpoints
from validate_gate04 import records,valid_id,valid_uuid
from datetime import datetime,timezone
def at(s):return datetime.fromisoformat(s.replace("Z","+00:00"))
def one(rows,**kw):
    found=[r for r in rows if subset(kw,r)]
    require(len(found)==1,"Missing/ambiguous evidence");return found[0]
def expected_tcp(src,target):
    return "connected" if target in ALLOW.get(src,set()) or (src=="vertex" and target in ("google-api","metadata")) else "timeout"
def matrix(source,rows,plan):
    probes=[r for r in rows if r.get("event")=="tcp_probe"]
    pathset={(t,k,ip,pt,i) for t,k,ip,pt in endpoints(plan) for i in (1,2)}
    actual={(r["target"],r["kind"],r["ip"],r["port"],r["round"]) for r in probes}
    require(actual==pathset and len(probes)==len(pathset),"Missing, duplicate or stale TCP probe")
    for r in probes:
        want=expected_tcp(source,r["target"])
        require(r["result"]==want and type(r["elapsed_ms"]) is int and 0<=r["elapsed_ms"]<=6000,"Unexpected TCP result: "+source+" -> "+r["target"]+"/"+r["kind"])
        if want=="timeout":require(r["elapsed_ms"]>=2300,"Premature error classified as timeout")
    if source in ("gateway","mcp","agent"):one(rows,event="dns_probe",target={"gateway":"mcp","mcp":"pki","agent":"gateway"}[source],status="PASS")
    elif source=="vertex":one(rows,event="vertex_probe",status="PASS",detail="metadata_ADC_nonempty_response")
    one(rows,event="probe_complete",status="RECORDED")
    require(len(rows)==len(probes)+1+(1 if source in ("gateway","mcp","agent","vertex") else 0),"Unexpected probe events")
    return [{"target":r["target"],"kind":r["kind"],"round":r["round"],"result":r["result"],"elapsed_ms":r["elapsed_ms"]} for r in probes]
def audit_job(g1,obj,cfg,checks):
    ns=obj["metadata"]["namespace"];n=obj["metadata"]["name"];cur=kget(g1,"job",n,ns);st=cur["status"];want=obj["spec"];actual=cur["spec"]
    require(st.get("succeeded")==1 and not st.get("failed",0) and st.get("completionTime") and actual.get("backoffLimit")==0 and actual.get("activeDeadlineSeconds")==180,"Job incomplete")
    require(safe_pod(want["template"]["spec"],actual["template"]["spec"]) and subset(want["template"]["metadata"]["labels"],actual["template"]["metadata"]["labels"]),"Probe template differs")
    owned=[p for p in kget(g1,"pods",ns=ns)["items"] if any(o.get("uid")==cur["metadata"]["uid"] for o in p["metadata"].get("ownerReferences",[]))]
    require(len(owned)==1,"Unexpected job Pod count");p=owned[0]
    require(safe_pod(want["template"]["spec"],p["spec"]) and subset(want["template"]["metadata"]["labels"],p["metadata"].get("labels",{})) and p["status"]["phase"]=="Succeeded" and
        not any(c.get("type") in ("Ready",GATE) and c.get("status")=="True" for c in p["status"].get("conditions",[])),"Unsafe or Ready probe Pod")
    require(len(p["status"].get("containerStatuses",[]))==1 and p["status"]["containerStatuses"][0]["restartCount"]==0,"Probe restarted")
    r=run(["kubectl","--context",g1.context,"-n",ns,"logs",p["metadata"]["name"],"--tail=-1"])
    require(r.returncode==0,"Pod log unavailable")
    rows=records(r.stdout);src,rid,mode=want["template"]["spec"]["containers"][0]["args"]
    require(rows and all(r.get("source")==src and r.get("mode")==mode and r.get("run_id")==cfg.run_id and
        at(st["startTime"])-timedelta(seconds=2)<=at(r["at"])<=at(st["completionTime"])+timedelta(seconds=2) for r in rows),"Unbound log evidence")
    return rows
def correlate_rate(rows,gw,mcp,backend,principal,revision):
    cert=one(rows,event="rate_cert");serial=cert["serial"]
    require(re.fullmatch(r"[0-9A-F]+",serial) and re.fullmatch(r"[a-f0-9]{64}",cert["spki_sha256"]),"Cert public facts")
    calls=[r for r in rows if r.get("event")=="rate_http"]
    require(len(calls)==22,"Exact HTTP test inventory")
    one(calls,kind="baseline",http_status=401);one(calls,kind="body",http_status=413)
    burst=[r for r in calls if r["kind"]=="burst"];require(len(burst)==20 and all(r["http_status"] in (401,429) for r in burst),"Burst inventory")
    seen=set();rejected=0
    def unique(gid):
        require(valid_id(gid) and gid not in seen,"Duplicate request identifier");seen.add(gid)
    for c in calls:
        gid=c["gateway_request_id"];unique(gid);require(valid_id(c["probe_id"]),"Probe ID");status=c["http_status"]
        g=one(gw,event="gateway_request",request_id=gid,probe_id=c["probe_id"],status=status,client_verify="SUCCESS",client_serial=serial,tls_protocol="TLSv1.3",identity_allowed=1)
        if status==401:
            require(g["upstream_status"]=="401","Not actual MCP OAuth deny")
            one(mcp,event="edge_certificate_verified",gateway_request_id=gid,spki_sha256=cert["spki_sha256"],client_cert_sha256=cert["cert_sha256"])
            one(mcp,event="oauth_decision",gateway_request_id=gid,decision="deny",status=401,reason="missing_token")
            require(not any(r.get("gateway_request_id")==gid and r.get("event") in ("policy_decision","policy_dispatch","policy_receipt") for r in mcp),"OAuth denial reached policy/dispatch")
        else:
            require(g.get("upstream_status") in ("-","",None) and not any(r.get("gateway_request_id")==gid for r in mcp),"Gateway-denied request reached MCP")
            if status==429:
                require(g.get("rate_limit")=="REJECTED" or g.get("connection_limit")=="REJECTED","Missing enforcement evidence")
                rejected+=g.get("rate_limit")=="REJECTED"
    require(rejected>0,"No actual request rate rejection")
    slow=one(rows,event="slow_body");require(valid_id(slow["probe_id"]) and 6<=slow["elapsed_s"]<=13 and slow["response"] in ("closed","HTTP408"),"Slow timeout")
    s=one(gw,event="gateway_request",probe_id=slow["probe_id"],status=408,client_verify="SUCCESS",client_serial=serial)
    unique(s["request_id"]);require(s["upstream_status"] in ("-","",None) and not any(r.get("gateway_request_id")==s["request_id"] for r in mcp),"Stalled body forwarded")
    decisions=[];receipts=[]
    for phase in ("authorized_before","authorized_after"):
        r=one(rows,event=phase,principal=principal)
        require([(t["kingdom"],t["expected"]) for t in r["traces"]]==[("falcon","allow"),("lindworm","deny")],"Regression cases")
        for t in r["traces"]:
            gid=t["gateway_request_id"];unique(gid)
            one(gw,event="gateway_request",request_id=gid,probe_id=t["probe_id"],tls_protocol="TLSv1.3",client_verify="SUCCESS",client_serial=serial,status=200,upstream_status="200")
            one(mcp,event="edge_certificate_verified",gateway_request_id=gid,spki_sha256=cert["spki_sha256"],client_cert_sha256=cert["cert_sha256"])
            one(mcp,event="oauth_decision",gateway_request_id=gid,decision="allow",oauth_client=principal["client_id"],oauth_subject=principal["subject"])
            base={"gateway_request_id":gid,"policy_revision":revision,"tool":"get_kingdom_status","oauth_client":principal["client_id"],"oauth_subject":principal["subject"],"resource":{"kind":"kingdom","target":"status","kingdom":t["kingdom"]}}
            allow=t["expected"]=="allow";d=one(mcp,event="policy_decision",allow=allow,reason="explicit_grant" if allow else "default_deny",**base);did=d["decision_id"]
            require(valid_uuid(did) and did not in decisions,"Decision ID");decisions.append(did)
            if allow:
                rid=t["receipt_id"];require(valid_uuid(rid) and rid not in receipts,"Receipt ID");receipts.append(rid)
                one(mcp,event="policy_dispatch",decision_id=did,**base);one(mcp,event="policy_receipt",decision_id=did,receipt_id=rid,**base)
                one(backend,event="backend_operation",request_id=rid,operation="get_kingdom_status",kingdom="falcon",outcome="success",reason="simulated")
            else:require(t["decision_id"]==did and not any(x.get("decision_id")==did and x.get("event") in ("policy_dispatch","policy_receipt") for x in mcp),"Cross-kingdom dispatch")
    for event,key,want in (("policy_decision","decision_id",decisions),("policy_receipt","receipt_id",receipts),("tool_dispatch","request_id",receipts)):
        actual=[r.get(key) for r in mcp if r.get("event")==event]
        require(len(actual)==len(want) and set(actual)==set(want),"Unexpected dispatch inventory")
    one(rows,event="rate_complete",status="PASS")
    require(len(rows)==27,"Unexpected rate events") # cert, 2 authorization results, 22 HTTP, slow, complete
    return {"rate_limited":rejected,"http_429":sum(r["http_status"]==429 for r in calls),"request_body_limit":413,"stalled_body":408,"policy_decisions":decisions,"authorized_receipts":receipts,"client_spki":cert["spki_sha256"]}
def admission(g1,g2,checks,cfg):
    # All dry-run, no object persisted. Positive control proves operator admission is functional.
    ns=TEST_NS;name="p10-gate09-admission-"+cfg.run_id
    c={"name":"probe","image":g2.image,"command":["python","-c","pass"],"volumeMounts":[]}
    ps=pod(c,[],"network-probe-sa","Never")
    base={"apiVersion":"v1","kind":"Pod","metadata":{"name":name,"namespace":ns},"spec":ps}
    svc={"apiVersion":"v1","kind":"Service","metadata":{"name":name,"namespace":ns},"spec":{"type":"ClusterIP","selector":{"p10-gate09-role":"nonexistent"},"ports":[{"port":8080,"targetPort":8080}]}}
    def dry(obj,pattern=None):
        try:r=subprocess.run(["kubectl","--context",g1.context,"create","--dry-run=server","-f","-","-o","name"],input=json.dumps(obj),text=True,capture_output=True,timeout=45)
        except (OSError,subprocess.TimeoutExpired):raise ValueError("Admission API unreachable")
        return ((r.returncode==0) if pattern is None else (r.returncode!=0 and re.search(pattern,r.stderr,re.I) is not None)), "Server dry-run " + ("accepted" if pattern is None else "expected specific admission rejection")
    report_check(checks,"admission-valid-pod",lambda:dry(base))
    bad=copy.deepcopy(base);bad["spec"]["containers"][0]["securityContext"]["privileged"]=True
    report_check(checks,"admission-reject-privileged",lambda:dry(bad,r"violates PodSecurity.*restricted"))
    bad_cpu=copy.deepcopy(base);bad_cpu["spec"]["containers"][0]["resources"]["limits"]["cpu"]="3"
    report_check(checks,"admission-reject-limit",lambda:dry(bad_cpu,r"maximum cpu usage per Container|max(imum)? .*cpu.*limit|cpu.*maximum.*2"))
    report_check(checks,"quota-valid-service",lambda:dry(svc))
    bad_svc=copy.deepcopy(svc);bad_svc["spec"]["type"]="NodePort"
    report_check(checks,"quota-reject-nodeport",lambda:dry(bad_svc,r"exceeded quota:.*p10-quota.*services.nodeports"))
def rbac(g1,checks):
    agents=[(OBS,"vertex-probe-sa"),(OBS,SA),(TEST_NS,SA),(TEST_NS,"network-probe-sa")]
    caps=[("get","secrets"),("list","secrets"),("watch","secrets"),("create","pods"),("create","jobs.batch"),("create","deployments.apps"),
          ("patch","pods"),("update","pods"),("delete","pods"),("patch","deployments.apps"),("update","deployments.apps"),("delete","deployments.apps"),
          ("create","statefulsets.apps"),("create","daemonsets.apps"),("create","cronjobs.batch"),("create","services"),("update","pods/ephemeralcontainers"),("create","pods/exec"),
          ("create","pods/attach"),("create","pods/portforward"),("create","serviceaccounts/token"),("create","networkpolicies.networking.k8s.io"),
          ("patch","networkpolicies.networking.k8s.io"),("update","networkpolicies.networking.k8s.io"),("delete","networkpolicies.networking.k8s.io"),("create","rolebindings.rbac.authorization.k8s.io"),
          ("patch","rolebindings.rbac.authorization.k8s.io"),("patch","serviceaccounts"),
          ("patch","resourcequotas"),("patch","configmaps")]
    # All agent SAs across all project namespaces; all original + credential-free probe SAs in own & PKI/MCP.
    pairs=set((src,sa,ns,verb,res) for src,sa in agents for ns in NAMES for verb,res in caps)
    for src,sa in {(ns,n) for ns,n in NAMES.items()}|{(ns,SA) for ns in NAMES}:
        if (src,sa) in agents:continue
        for ns in {src,PKI,MCP_NS}:
            for verb,res in [("get","secrets"),("list","secrets"),("create","pods"),("update","pods/ephemeralcontainers"),("create","pods/exec"),("patch","deployments.apps"),("patch","networkpolicies.networking.k8s.io")]:
                pairs.add((src,sa,ns,verb,res))
    def check(q):
        src,sa,ns,verb,res=q
        resource,*sub=res.split("/")
        command=["kubectl","--context",g1.context,"auth","can-i",verb,resource,"--as=system:serviceaccount:"+src+":"+sa,
            "--as-group=system:serviceaccounts","--as-group=system:serviceaccounts:"+src,"--as-group=system:authenticated"]
        if sub:command+=["--subresource="+sub[0]]
        if ns:command+=["-n",ns]
        try:r=run(command,timeout=60)
        except Exception:return "INCONCLUSIVE"
        ans=r.stdout.strip()
        if ans=="yes" and r.returncode==0:return "FAIL"
        if ans=="no" and r.returncode==1 and not re.search(r"forbidden|unauthorized",r.stderr,re.I):return "PASS"
        return "INCONCLUSIVE"
    for src,sa in agents:
        for verb,res in [("patch","namespaces"),("create","clusterrolebindings.rbac.authorization.k8s.io"),("impersonate","users"),("list","nodes")]:
            pairs.add((src,sa,None,verb,res))
    qs=sorted(pairs,key=str)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:answers=list(pool.map(check,qs))
    counts={state:answers.count(state) for state in ("PASS","FAIL","INCONCLUSIVE")}
    checks.append({"check":"rbac-effective-agent-and-serviceaccount-denials","status":"FAIL" if counts["FAIL"] else "INCONCLUSIVE" if counts["INCONCLUSIVE"] else "PASS","detail":str(counts)})
    return {"counts":counts,"exceptions":[{"principal":src+"/"+sa,"namespace":ns,"verb":v,"resource":r,"status":ans} for (src,sa,ns,v,r),ans in zip(qs,answers) if ans!="PASS"]}
def iam_review(g1,checks):
    def check():
        project=cmd_json(["gcloud","projects","describe",g1.project,"--format=json"])
        role=cmd_json(["gcloud","iam","roles","describe","project10VertexProbe","--project",g1.project,"--format=json"])
        require(set(role.get("includedPermissions",[]))=={"aiplatform.endpoints.predict"} and role.get("stage")!="DISABLED","Inference role drift")
        prefix=f"principal://iam.googleapis.com/projects/{project['projectNumber']}/locations/global/workloadIdentityPools/{g1.project}.svc.id.goog/subject/ns/"
        intended=prefix+OBS+"/sa/vertex-probe-sa"
        pol=cmd_json(["gcloud","projects","get-iam-policy",g1.project,"--format=json"])
        # Limited review of direct project-level WIF grants; inherited/cloud policies require separate review.
        direct=[b for b in pol.get("bindings",[]) if intended in b.get("members",[])]
        require(all(not b.get("condition") for b in direct),"Unexpected conditional WIF grants")
        found=[b["role"] for b in direct]
        require(found==["projects/"+g1.project+"/roles/project10VertexProbe"],"Unexpected direct inference binding")
        for b in pol.get("bindings",[]):
            for member in b.get("members",[]):
                if member.startswith(prefix) and member[len(prefix):].split("/")[0] in NAMES and member!=intended:raise ValueError("Other project workload direct IAM grant")
                if member.startswith("principalSet://") and g1.project+".svc.id.goog/" in member:raise ValueError("Broad WIF principalSet; instructor review required")
                if member.startswith("serviceAccount:"+g1.project+".svc.id.goog[") and any("["+ns+"/" in member for ns in NAMES):raise ValueError("Legacy KSA mapping; review required")
        for ns,sa in NAMES.items():
            require(not kget(g1,"serviceaccount",sa,ns)["metadata"].get("annotations",{}).get("iam.gke.io/gcp-service-account"),"KSA to GSA annotation drift")
        return True,"Direct project WIF custom role and principal reviewed; inherited/GSA/resource-level IAM not certified"
    report_check(checks,"project-wif-binding",check)
def logs(g1,ns,dep):
    r=run(["kubectl","--context",g1.context,"-n",ns,"logs","deployment/"+dep,"--tail=-1"])
    require(r.returncode==0,"Runtime logs unavailable");return records(r.stdout)
def live(g1,g2,cfg,facts,certs,per,op,active,upgrade,directory,checks):
    prior_baseline(g1,checks,per,active,cfg,facts,True)
    if not ok(checks):return
    plan=snapshot(g1,facts);manifest=groups(cfg,g1,g2,plan,certs,directory,facts)
    for obj in manifest["00-config.json"]:
        n=obj["metadata"]["name"];ns=obj["metadata"]["namespace"];kind=obj["kind"]
        def f(obj=obj,n=n,ns=ns,kind=kind):
            c=kget(g1,kind.lower(),n,ns)
            if kind=="ServiceAccount":return c.get("automountServiceAccountToken") is False and not c["metadata"].get("annotations",{}).get("iam.gke.io/gcp-service-account"),"Tokenless dedicated probe SA"
            return c.get("data")==obj["data"] and c.get("immutable") is True,"Exact immutable code and endpoint snapshot"
        report_check(checks,"probe-config-"+ns+"-"+n,f)
    if not ok(checks):return
    facts["network_matrix"]={}
    for j in manifest["03-network-jobs.json"]:
        src=j["spec"]["template"]["spec"]["containers"][0]["args"][0]
        def f(j=j,src=src):
            rows=audit_job(g1,j,cfg,checks)
            try:facts["network_matrix"][src]=matrix(src,rows,plan)
            except ValueError as e:return False,str(e)
            return True,"Actual two attempts for each Service/Pod/VIP; timeout is denial, refusal is not"
        report_check(checks,"matrix-"+src,f)
    def rate():
        rows=audit_job(g1,manifest["04-rate-job.json"][0],cfg,checks)
        start=min(at(r["at"]) for r in rows);end=max(at(r["at"]) for r in rows)
        require(all(certs[k].not_valid_before_utc<=start and end<certs[k].not_valid_after_utc for k in ACTIVE_SECRETS),"Infrastructure certs not current during runtime exercise")
        p=next(p.model_dump() for p in directory.principals if p.client_id=="p10-agent")
        facts["gateway_hardening"]=correlate_rate(rows,logs(g1,GW_NS,"mcp-gateway"),logs(g1,MCP_NS,"mcp-server"),logs(g1,"p10-falcon","falcon"),p,facts["policy_revision"])
        return True,"Real valid mTLS and OAuth/OPA policy regression; gateway 429, 413, 408 correlated to no upstream dispatch"
    report_check(checks,"gateway-runtime-guards",rate)
    def runtime():
        r=run(["kubectl","--context",g1.context,"-n",GW_NS,"exec","deployment/mcp-gateway","--","/usr/sbin/nginx","-t","-c","/etc/p10/config/nginx.conf"])
        return r.returncode==0,"Actual NGINX config syntax"
    report_check(checks,"nginx-runtime",runtime)
    report_check(checks,"endpoints-stable",lambda:(snapshot(g1,facts)==plan,"No target replacement or ready probe endpoint during validation"))
    admission(g1,g2,checks,cfg);iam_review(g1,checks)
    facts["rbac"]=rbac(g1,checks)
    # Validate live Pod inventory (no arbitrary extra workloads or external service account attachments).
    for ns in NAMES:
        def inventory(ns=ns):
            pods=kget(g1,"pods",ns=ns)["items"]
            expected_jobs=[j for j in manifest["03-network-jobs.json"]+manifest["04-rate-job.json"] if j["metadata"]["namespace"]==ns]
            expected_deps=[x for x in op if x["kind"]=="Deployment" and x["metadata"]["namespace"]==ns]
            require(len(pods)==len(expected_jobs)+len(expected_deps),"Unexpected workload inventory")
            for p in pods:
                require(p["spec"].get("automountServiceAccountToken") is False and not p["spec"].get("hostNetwork") and not p["spec"].get("ephemeralContainers"),"Unsafe pod/token")
            return True,"Only expected tokenless operational and assessment pods"
        report_check(checks,"pod-inventory-"+ns,inventory)
def main():
    p=argparse.ArgumentParser();args(p);p.add_argument("--report",required=True);a=p.parse_args();checks=[];facts={}
    path=Path(a.report);side=path.with_suffix(path.suffix+".sha256")
    if path.exists() or side.exists():raise SystemExit("New evidence path required")
    try:
        g1,g2,cfg,facts,certs,per,op,active,upgrade,directory=load(a,checks)
        if ok(checks):live(g1,g2,cfg,facts,certs,per,op,active,upgrade,directory,checks)
    except Exception as e:checks.append({"check":"validation","status":"INCONCLUSIVE","detail":type(e).__name__+"; inspect locally"})
    status="FAIL" if any(c["status"]=="FAIL" for c in checks) else "PASS" if ok(checks) else "INCONCLUSIVE"
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps({"project":"Project10","gate":"09","phase":"live","status":status,"timestamp":now().isoformat(),
        "config_sha256":digest(a.config),"gate08_evidence_sha256":facts.get("gate08_evidence_sha256"),"facts":facts,"checks":checks},indent=2)+"\n")
    side.write_text(digest(path)+"  "+path.name+"\n")
    for c in checks:print(c["status"],c["check"],c["detail"])
    print("Gate09:",status);return 0 if status=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
