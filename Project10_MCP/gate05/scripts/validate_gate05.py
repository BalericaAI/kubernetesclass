#!/usr/bin/env python3
"""Independent read-only live acceptance; no Secret payloads printed or recorded."""
import argparse,sys
from datetime import datetime
from gate05_common import *
from validate_gate04 import records,unique,valid_id,valid_uuid,trace_chain
def correlate(results,gw,mcp,backends,certs):
    traces=[];denials=[]
    policy=[x for x in mcp if x.get("event")=="upstream_tls_policy"]
    require(len(policy)==1 and subset({"client_certificate_required":True,"tls_min":"TLSv1_3","tls_max":"TLSv1_3",
            "server_name":MCP_HOST,"server_sha256":fingerprint(certs["mcp-server"]),
            "approved_peer_sha256":fingerprint(certs["upstream-client"])},policy[0]),"Active TLS policy evidence")
    require(sum(x.get("event")=="upstream_sni_reject" and x.get("reason")=="unrecognized_server_name" for x in mcp)==1,"Explicit server SNI denial log")
    for mode in ("exercise","after"):
        sdk=results[mode]["cases"]["sdk"]
        require(sdk["protocol"]==PROTOCOL and sdk["sdk"]==SDK_VERSION and sdk["spoof"]==(mode=="exercise") and valid_id(sdk["probe_id"]),"Actual SDK record")
        ts=sdk["traces"]
        require(len(ts)==2 and {x["kingdom"] for x in ts}=={"falcon","lindworm"},"Both kingdoms required")
        for t in ts:
            gid=t["gateway_request_id"];rid=t["request_id"]
            require(valid_id(gid) and gid!="f"*32 and valid_uuid(rid) and t["operation"]=="get_kingdom_status","Real ID and operation")
            g=[x for x in gw if x.get("event")=="gateway_request" and x.get("request_id")==gid]
            u=[x for x in mcp if x.get("event")=="upstream_request" and x.get("gateway_request_id")==gid]
            receipts=[x for x in mcp if x.get("event")=="trusted_tool_receipt" and x.get("receipt_id")==rid]
            require(len(g)==len(u)==len(receipts)==1,"Unique cross-hop records")
            g,u,r=g[0],u[0],receipts[0]
            require(g["probe_id"]==sdk["probe_id"] and g["tls_protocol"]=="TLSv1.3" and g["client_verify"]=="SUCCESS" and
                g["identity_allowed"]==1 and g["client_serial"]==serial_hex(certs["client"]) and g["status"]==200 and g["upstream_status"]=="200","Verified edge")
            identity={"gateway_request_id":gid,"client_identity":CLIENT,"client_serial":serial_hex(certs["client"]),
                      "client_cert_sha256":fingerprint(certs["client"])}
            require(subset(identity,u) and subset(identity,r) and u["peer_sha256"]==fingerprint(certs["upstream-client"]) and u["tls"]=="TLSv1.3" and u["status"]==200 and
                    r["kingdom"]==t["kingdom"] and r["operation"]==t["operation"],"Verified upstream and sanitized identity")
            traces.append(t)
    require(len({x["gateway_request_id"] for x in traces})==4,"Request ID reuse")
    require(trace_chain(traces,mcp,backends),"MCP/backend receipt mismatch")
    from upstream_probe import approved_direct
    for case,r in results["direct"]["cases"].items():
        require(approved_direct(case,r,fingerprint(certs["mcp-server"])),"Wrong direct negative outcome")
        if case in ("ai-cert","same-profile-not-enrolled"):
            deny=r["deny_id"];leaf="client" if case=="ai-cert" else "other-peer"
            match=[x for x in mcp if x.get("event")=="upstream_reject" and x.get("deny_id")==deny]
            require(len(match)==1 and match[0]["reason"]=="unapproved_peer" and match[0]["peer_sha256"]==fingerprint(certs[leaf]),"Direct denial not correlated")
            denials.append(deny)
    require(len(set(denials))==2,"Duplicate rejection IDs")
    return {"traces":traces,"direct_denial_ids":denials}
def live(a,g1,g2,g4,cfg,certs,checks,facts):
    from validate_gate01 import kget,run,report_check,ok,Unavailable
    expected=objects(cfg,g1,g2,g4,certs);results={};times={}
    def logs(kind,n,ns):
        r=run(["kubectl","--context",g1.context,"-n",ns,"logs",f"{kind}/{n}","--tail=1000"])
        if r.returncode:raise Unavailable("Logs unavailable")
        return records(r.stdout)
    for group in expected.values():
        for obj in group:
            kind=obj["kind"];n=obj["metadata"]["name"];ns=obj["metadata"]["namespace"]
            if kind=="NetworkPolicy":continue
            def check(kind=kind,n=n,ns=ns,obj=obj):
                actual=kget(g1,kind.lower(),n,ns)
                if kind=="ConfigMap":return actual.get("data")==obj["data"],"Exact reviewed public config/source"
                spec=actual["spec"];want=obj["spec"];status=actual.get("status",{})
                if kind=="Service":
                    return subset(want,spec) and not spec.get("externalIPs") and not any(p.get("nodePort") for p in spec["ports"]),"Private Service; only HTTPS port"
                require(safe_pod(want["template"]["spec"],spec["template"]["spec"]),"Pod spec differs")
                pods=kget(g1,"pods",ns=ns)["items"]
                if kind=="Deployment":
                    ls=want["selector"]["matchLabels"];selected=[p for p in pods if subset(ls,p["metadata"].get("labels",{})) and not p["metadata"].get("deletionTimestamp")]
                    good=(len(selected)==1 and safe_pod(want["template"]["spec"],selected[0]["spec"]) and
                          subset(want["template"]["metadata"]["annotations"],selected[0]["metadata"].get("annotations",{})) and
                          any(c.get("type")=="Ready" and c.get("status")=="True" for c in selected[0]["status"].get("conditions",[])))
                    return good and spec["selector"]==want["selector"] and spec["replicas"]==1 and status.get("updatedReplicas")==status.get("readyReplicas")==1 and status.get("observedGeneration")==actual["metadata"]["generation"],"Single fresh restricted pinned Pod"
                mode=want["template"]["spec"]["containers"][0]["args"][0]
                owned=[p for p in pods if any(o.get("uid")==actual["metadata"]["uid"] for o in p["metadata"].get("ownerReferences",[]))]
                require(status.get("succeeded")==1 and not status.get("failed",0) and len(owned)==1 and safe_pod(want["template"]["spec"],owned[0]["spec"]) and subset(want["template"]["metadata"]["labels"],owned[0]["metadata"].get("labels",{})) and spec.get("backoffLimit")==0 and spec.get("activeDeadlineSeconds")==180,"Expected completed Job and admitted Pod")
                r=unique(logs("job",n,ns),"gate05-"+mode)
                wanted={"no-cert","ai-cert","same-profile-not-enrolled","wrong-sni"} if mode=="direct" else {"sdk","direct-network-denied"}
                require(r["status"]=="PASS" and r["scope"]=="live" and r["checks"]==dict.fromkeys(wanted,"PASS"),"Job test failures")
                require(set(r["cases"])==(wanted if mode=="direct" else {"sdk"}),"Wrong case inventory")
                if mode!="direct":require(r["gateway_sha256"]==fingerprint(certs["gateway"]),"Gateway pin")
                results[mode]=r;times[mode]=(status["startTime"],status["completionTime"])
                return True,"Actual completed probe and exact evidence"
            report_check(checks,kind.lower()+"-"+n,check)
    def inventory(ns):
        r=run(["kubectl","--context",g1.context,"-n",ns,"get","secrets","-o","name"])
        if r.returncode:raise Unavailable("Secret inventory")
        return set(r.stdout.splitlines())=={"secret/"+n for s,n in SECRETS.values() if s==ns},"Expected named credential inventory (no values)"
    for ns in (GW_NS,MCP_NS,TEST_NS):report_check(checks,"secrets-"+ns,lambda ns=ns:inventory(ns))
    def nginx():
        prefix=["kubectl","--context",g1.context,"-n",GW_NS,"exec","deployment/mcp-gateway","--","/usr/sbin/nginx"]
        ver=run(prefix+["-v"]);t=run(prefix+["-t","-c","/etc/p10/config/nginx.conf"])
        return ver.returncode==0 and ("nginx version: nginx/"+NGINX_VERSION) in (ver.stdout+ver.stderr).splitlines() and t.returncode==0,"Actual pinned NGINX + syntax and cert load"
    report_check(checks,"nginx-runtime",nginx)
    if not ok(checks):return
    def seq():
        first,direct,last=[times[n] for n in ("exercise","direct","after")]
        parse=lambda s:datetime.fromisoformat(s.replace("Z","+00:00"))
        return first[1]<=direct[0] and direct[1]<=last[0] and all(certs[k].not_valid_before_utc<=parse(first[0]) and parse(last[1])<certs[k].not_valid_after_utc for k in PROFILE),"Direct exceptions bracketed by normal isolated success; certs valid"
    report_check(checks,"sequence",seq)
    def correlation():
        sys.path.insert(0,str(GATE05.parent/"gate02/src"))
        facts.update(correlate(results,logs("deployment","mcp-gateway",GW_NS),
            logs("deployment","mcp-server",MCP_NS),{k:logs("deployment",k,"p10-"+k) for k in ("falcon","lindworm")},certs))
        return True,"Four unique gateway→MCP→backend receipts, verified identity and two direct rejections"
    report_check(checks,"cross-hop-correlation",correlation)
def main():
    p=argparse.ArgumentParser();add_args(p);p.add_argument("--report",required=True);a=p.parse_args()
    checks=[];facts={};config_hash=None
    try:
        g1,g2,g4,cfg,certs,facts=guard(a,checks,live=True);config_hash=digest(a.config)
        facts.update({"run_id":cfg.run_id,"leaf_fingerprints":{k:fingerprint(certs[k]) for k in PROFILE}})
        if all(c["status"]=="PASS" for c in checks):live(a,g1,g2,g4,cfg,certs,checks,facts)
    except Exception as exc:checks.append({"check":"validation","status":"INCONCLUSIVE","detail":type(exc).__name__+"; inspect locally"})
    status="FAIL" if any(c["status"]=="FAIL" for c in checks) else "PASS" if checks and all(c["status"]=="PASS" for c in checks) else "INCONCLUSIVE"
    path=Path(a.report);path.parent.mkdir(parents=True,exist_ok=True)
    if path.exists() or path.with_suffix(path.suffix+".sha256").exists():raise SystemExit("New evidence filename required")
    path.write_text(json.dumps({"project":"Project10","gate":"05","phase":"live","status":status,"timestamp":now().isoformat(),
        "config_sha256":config_hash,"gate04_evidence_sha256":facts.get("gate04_evidence_sha256"),"facts":facts,"checks":checks},indent=2)+"\n")
    path.with_suffix(path.suffix+".sha256").write_text(digest(path)+"  "+path.name+"\n")
    for c in checks:print(c["status"],c["check"],c["detail"])
    print("Gate05:",status);return 0 if status=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
