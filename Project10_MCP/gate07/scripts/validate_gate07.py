#!/usr/bin/env python3
"""Read-only independent evidence validation. No AI decision, no Secret values."""
import argparse,re
from datetime import datetime
from gate07_common import *
from validate_gate04 import records,unique,valid_id,valid_uuid
from matrix_contract import cases
MODES=("matrix","unavailable","malformed","after")
def correlate(results,gw,mcp,backends,certs,directory,revision):
    def one(rows,**fields):
        matches=[x for x in rows if subset(fields,x)]
        require(len(matches)==1,"Missing/ambiguous exact event");return matches[0]
    peer_sha=fingerprint(certs["upstream-client"])
    one(mcp,event="upstream_tls_policy",client_certificate_required=True,tls_min="TLSv1_3",tls_max="TLSv1_3",server_name=MCP_HOST,
        server_sha256=fingerprint(certs["mcp-server"]),approved_peer_sha256=peer_sha)
    keyset=results["matrix"]["jwks_sha256"]
    require(re.fullmatch("[a-f0-9]{64}",keyset) is not None and all(r["jwks_sha256"]==keyset for r in results.values()),"Keyset drift")
    one(mcp,event="oauth_keyset",jwks_sha256=keyset)
    gids=set();dids=set();rids=set();evidence=[]
    for mode in MODES:
        report=results[mode];expected=cases(mode)
        require(len(report["traces"])==len(expected),"Matrix size")
        for t,(actor,tool,args,expect) in zip(report["traces"],expected):
            principal=next(p for p in directory.principals if p.client_id==actor)
            leaf=certs["client" if actor=="p10-agent" else "other-client"]
            target=args.get("key",args.get("service","status" if tool.startswith("get_") else "services"))
            kind="note" if "key" in args else "service" if "service" in args else "kingdom"
            resource={"kingdom":args["kingdom"],"kind":kind,"target":target}
            gid=t["gateway_request_id"];require(valid_id(gid) and gid!="f"*32 and gid not in gids and valid_id(t["probe_id"]),"Unique gateway ID");gids.add(gid)
            require(subset({"actor":actor,"tool":tool,"kingdom":args["kingdom"],"target":target,"expected":expect},t),"Case oracle mismatch")
            binding={"oauth_client":actor,"oauth_subject":principal.subject}
            one(gw,event="gateway_request",request_id=gid,probe_id=t["probe_id"],tls_protocol="TLSv1.3",client_verify="SUCCESS",
                client_serial=serial_hex(leaf),identity_allowed=1,status=200,upstream_status="200")
            one(mcp,event="oauth_decision",gateway_request_id=gid,decision="allow",reason="verified_identity",peer_sha256=peer_sha,client_cert_sha256=fingerprint(leaf),**binding)
            one(mcp,event="upstream_request",gateway_request_id=gid,peer_sha256=peer_sha,tls="TLSv1.3",status=200,client_identity=principal.san,client_serial=serial_hex(leaf),client_cert_sha256=fingerprint(leaf))
            allow=expect=="allow";base={"gateway_request_id":gid,"policy_revision":revision,"tool":tool,"resource":resource,**binding}
            d=one(mcp,event="policy_decision",allow=allow,reason="explicit_grant" if allow else expect,**base)
            did=d["decision_id"];require(valid_uuid(did) and did not in dids,"Unique policy decision ID");dids.add(did)
            if allow:
                rid=t["receipt_id"];require(valid_uuid(rid) and rid not in rids,"Unique backend receipt");rids.add(rid)
                one(mcp,event="policy_dispatch",decision_id=did,**base)
                one(mcp,event="policy_receipt",decision_id=did,receipt_id=rid,**base)
                one(mcp,event="tool_dispatch",request_id=rid,operation=tool,kingdom=args["kingdom"],outcome="attempt")
                one(mcp,event="tool_decision",request_id=rid,operation=tool,kingdom=args["kingdom"],outcome="success")
                one(backends[args["kingdom"]],event="backend_operation",request_id=rid,operation=tool,kingdom=args["kingdom"],outcome="success",reason="simulated")
                evidence.append({"mode":mode,**t,"decision_id":did})
            else:
                require(t["decision_id"]==did and not any((x.get("decision_id")==did or x.get("gateway_request_id")==gid) and x.get("event") in ("policy_dispatch","policy_receipt") for x in mcp),"Denied request dispatched")
                require(not any(x.get("request_id")==did for rows in backends.values() for x in rows),"Denied ID in backend")
                evidence.append({"mode":mode,**t})
    mismatch=results["matrix"]["cross_identity"];gid=mismatch["gateway_request_id"]
    require(valid_id(gid) and gid not in gids and mismatch["status"]==403 and valid_id(mismatch["probe_id"]),"Cross-token mismatch")
    one(gw,event="gateway_request",request_id=gid,probe_id=mismatch["probe_id"],status=403,upstream_status="403",client_verify="SUCCESS",identity_allowed=1,client_serial=serial_hex(certs["client"]))
    one(mcp,event="oauth_decision",gateway_request_id=gid,decision="deny",reason="certificate_token_mismatch",status=403)
    require(not any(x.get("gateway_request_id")==gid and x.get("event") in ("policy_decision","policy_dispatch","policy_receipt","upstream_request") for x in mcp),"OAuth deny reached app")
    # Same MCP pod across all four phases. Inventory exact, not simply absence of a denial ID.
    require(len([x for x in mcp if x.get("event")=="policy_decision"])==len(dids),"Extra/missing policy decisions")
    for event,key,expected in (("policy_dispatch","decision_id",{x["decision_id"] for x in evidence if x["expected"]=="allow"}),
                               ("policy_receipt","receipt_id",rids),("tool_dispatch","request_id",rids)):
        actual=[x.get(key) for x in mcp if x.get("event")==event]
        require(len(actual)==len(expected) and set(actual)==expected,"Unexpected dispatch/receipt inventory")
    return {"policy_revision":revision,"jwks_sha256":keyset,"traces":evidence,"allow_count":len(rids),"deny_count":len(dids)-len(rids),"cross_identity_denial":gid}
def live(g1,g2,g4,cfg,prior,certs,directory,checks,facts):
    from validate_gate01 import kget,run,report_check,ok,Unavailable
    expected=objects(cfg,g1,g2,g4,prior,certs,directory);results={};times={}
    def logs(kind,n,ns):
        r=run(["kubectl","--context",g1.context,"-n",ns,"logs",f"{kind}/{n}","--tail=-1"])
        if r.returncode:raise Unavailable("Logs unavailable")
        return records(r.stdout)
    for group_name,group in expected.items():
        if group_name=="fault-malformed.json":continue
        for obj in group:
            kind=obj["kind"];n=obj["metadata"]["name"];ns=obj["metadata"]["namespace"]
            if kind=="NetworkPolicy":continue
            def check(kind=kind,n=n,ns=ns,obj=obj):
                actual=kget(g1,kind.lower(),n,ns)
                if kind=="ConfigMap":return actual.get("data")==obj["data"] and actual.get("immutable") is True,"Exact public config/source"
                spec=actual["spec"];want=obj["spec"];status=actual.get("status",{})
                if kind=="Service":return subset(want,spec) and not spec.get("externalIPs") and not any(p.get("nodePort") for p in spec["ports"]),"Private HTTPS service"
                require(safe_pod(want["template"]["spec"],spec["template"]["spec"]),"Unexpected pod template")
                pods=kget(g1,"pods",ns=ns)["items"]
                if kind=="Deployment":
                    ls=want["selector"]["matchLabels"];selected=[p for p in pods if subset(ls,p["metadata"].get("labels",{})) and not p["metadata"].get("deletionTimestamp")]
                    good=(len(selected)==1 and safe_pod(want["template"]["spec"],selected[0]["spec"]) and
                        subset(want["template"]["metadata"].get("annotations",{}),selected[0]["metadata"].get("annotations",{})) and
                        any(c.get("type")=="Ready" and c.get("status")=="True" for c in selected[0]["status"].get("conditions",[])) and
                        len(selected[0]["status"].get("containerStatuses",[]))==1 and selected[0]["status"]["containerStatuses"][0]["restartCount"]==0)
                    return good and spec["selector"]==want["selector"] and spec["replicas"]==1 and status.get("updatedReplicas")==status.get("readyReplicas")==1 and status.get("observedGeneration")==actual["metadata"]["generation"],"Current pinned restricted Pod; Keycloak writable root exception"
                mode=want["template"]["spec"]["containers"][0]["args"][0]
                owned=[p for p in pods if any(o.get("uid")==actual["metadata"]["uid"] for o in p["metadata"].get("ownerReferences",[]))]
                require(status.get("succeeded")==1 and not status.get("failed",0) and len(owned)==1 and safe_pod(want["template"]["spec"],owned[0]["spec"]) and subset(want["template"]["metadata"]["labels"],owned[0]["metadata"].get("labels",{})) and spec.get("backoffLimit")==0 and spec.get("activeDeadlineSeconds")==360,"Expected completed Job")
                r=unique(logs("job",n,ns),"gate07-"+mode)
                require(r["status"]=="PASS" and r["scope"]=="live" and
                    r["revision"]==catalog(directory).revision and r["direct_network_denied"] is True and
                    r["opa_direct_checked"]==(mode!="unavailable") and (r["cross_identity"] is not None)==(mode=="matrix"),"Probe contract")
                results[mode]=r;times[mode]=(status["startTime"],status["completionTime"])
                return True,"Completed real OAuth + MCP policy probe"
            report_check(checks,kind.lower()+"-"+n,check)
    def inventory(ns):
        r=run(["kubectl","--context",g1.context,"-n",ns,"get","secrets","-o","name"])
        extras={IDNS:{"p10-gate06-realm"},TEST_NS:{"p10-gate07-client-credentials"}}.get(ns,set())
        return r.returncode==0 and set(r.stdout.splitlines())=={"secret/"+n for n in ({n for s,n in SECRETS.values() if s==ns}|extras)},"Expected named Secrets only; no values recorded"
    for ns in (GW_NS,MCP_NS,IDNS,TEST_NS,PNS):report_check(checks,"secrets-"+ns,lambda ns=ns:inventory(ns))
    def runtime():
        g=["kubectl","--context",g1.context,"-n",GW_NS,"exec","deployment/mcp-gateway","--","/usr/sbin/nginx"]
        v=run(g+["-v"]);t=run(g+["-t","-c","/etc/p10/config/nginx.conf"])
        k=run(["kubectl","--context",g1.context,"-n",IDNS,"exec","deployment/keycloak","--","/opt/keycloak/bin/kc.sh","--version"])
        o=run(["kubectl","--context",g1.context,"-n",PNS,"exec","deployment/opa-pdp","--","/opa","version"])
        return o.returncode==0 and re.search(r"\b"+re.escape(OPA_VERSION)+r"\b",o.stdout+o.stderr) is not None and v.returncode==t.returncode==k.returncode==0 and ("nginx version: nginx/"+NGINX_VERSION) in (v.stdout+v.stderr).splitlines() and re.search(r"\b"+re.escape(KC_VERSION)+r"\b",k.stdout+k.stderr) is not None,"NGINX config and actual NGINX/Keycloak/OPA versions"
    report_check(checks,"runtime-versions",runtime)
    def pdp_boundary():
        r=run(["kubectl","--context",g1.context,"-n",MCP_NS,"exec","deployment/mcp-server","--","python","/code/pdp_boundary_probe.py"])
        if r.returncode:return False,"OPA authenticated API boundary failed"
        result=unique(records(r.stdout),"gate07-pdp-api")
        return result=={"probe":"gate07-pdp-api","status":"PASS","revision":catalog(directory).revision},"Actual PDP positive, management API denied, no-cert not accepted"
    report_check(checks,"pdp-api-boundary",pdp_boundary)
    if not ok(checks):return
    def seq():
        parse=lambda s:datetime.fromisoformat(s.replace("Z","+00:00"))
        start,end=times[MODES[0]][0],times[MODES[-1]][1]
        return all(times[a][1]<=times[b][0] for a,b in zip(MODES,MODES[1:])) and all(certs[k].not_valid_before_utc<=parse(start) and parse(end)<certs[k].not_valid_after_utc for k in SECRETS),"Ordered jobs within all leaf validity windows"
    report_check(checks,"sequence",seq)
    def correlation():
        facts.update(correlate(results,logs("deployment","mcp-gateway",GW_NS),logs("deployment","mcp-server",MCP_NS),
                  {k:logs("deployment",k,"p10-"+k) for k in ("falcon","lindworm")},certs,directory,catalog(directory).revision))
        return True,"35 policy calls; 9 allowed, 26 denied; exact observed dispatch and receipt inventory plus cross-token denial"
    report_check(checks,"policy-cross-hop-correlation",correlation)
def main():
    p=argparse.ArgumentParser();add_args(p);p.add_argument("--report",required=True);a=p.parse_args()
    checks=[];facts={};config_hash=None
    try:
        g1,g2,g4,cfg,prior,certs,directory,facts=guard(a,checks,live=True);config_hash=digest(a.config)
        facts.update({"run_id":cfg.run_id,"issuer":ISSUER,"leaf_fingerprints":{k:fingerprint(certs[k]) for k in SECRETS},"directory_sha256":digest(a.directory)})
        if all(c["status"]=="PASS" for c in checks):live(g1,g2,g4,cfg,prior,certs,directory,checks,facts)
    except Exception as exc:checks.append({"check":"validation","status":"INCONCLUSIVE","detail":type(exc).__name__+"; inspect locally"})
    status="FAIL" if any(c["status"]=="FAIL" for c in checks) else "PASS" if checks and all(c["status"]=="PASS" for c in checks) else "INCONCLUSIVE"
    path=Path(a.report);path.parent.mkdir(parents=True,exist_ok=True)
    if path.exists() or path.with_suffix(path.suffix+".sha256").exists():raise SystemExit("New evidence filename required")
    path.write_text(json.dumps({"project":"Project10","gate":"07","phase":"live","status":status,"timestamp":now().isoformat(),
        "config_sha256":config_hash,"gate06_evidence_sha256":facts.get("gate06_evidence_sha256"),"facts":facts,"checks":checks},indent=2)+"\n")
    path.with_suffix(path.suffix+".sha256").write_text(digest(path)+"  "+path.name+"\n")
    for c in checks:print(c["status"],c["check"],c["detail"])
    print("Gate07:",status);return 0 if status=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
