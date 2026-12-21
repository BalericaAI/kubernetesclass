#!/usr/bin/env python3
"""Read-only live verification, independent of the model and probe verdict."""
import argparse,re
from datetime import datetime
from gate06_common import *
from validate_gate04 import records,unique,valid_id,valid_uuid,trace_chain
from oauth_contracts import CLIENT as SAN
NEG={"missing-token":(401,"missing_token"),"malformed-token":(401,"malformed_token"),
     "bad-signature":(401,"bad_signature"),"wrong-audience":(401,"wrong_audience"),
     "missing-scope":(403,"missing_scope"),"certificate-token-mismatch":(403,"certificate_token_mismatch"),
     "expired-token":(401,"expired_token")}
def correlate(results,gw,mcp,backends,certs,directory):
    def one(rows,**fields):
        found=[x for x in rows if subset(fields,x)]
        require(len(found)==1,"Missing or ambiguous correlated event");return found[0]
    peer_hash=fingerprint(certs["upstream-client"]);client_hash=fingerprint(certs["client"]);serial=serial_hex(certs["client"])
    principal=next(p for p in directory.principals if p.client_id=="p10-agent")
    identity={"oauth_client":principal.client_id,"oauth_subject":principal.subject}
    one(mcp,event="upstream_tls_policy",client_certificate_required=True,tls_min="TLSv1_3",tls_max="TLSv1_3",server_name=MCP_HOST,
        server_sha256=fingerprint(certs["mcp-server"]),approved_peer_sha256=peer_hash)
    require(results["exercise"]["jwks_sha256"]==results["after"]["jwks_sha256"],"Issuer keyset changed")
    keyset=one(mcp,event="oauth_keyset",jwks_sha256=results["exercise"]["jwks_sha256"])
    require(re.fullmatch(r"[a-f0-9]{64}",keyset["jwks_sha256"]) is not None,"Invalid digest")
    traces=[];used=set();denials=[]
    def fresh_id(gid):
        require(valid_id(gid) and gid!="f"*32 and gid not in used,"Invalid/reused gateway trace");used.add(gid)
    for mode in ("exercise","after"):
        sdk=results[mode]["cases"]["sdk"]
        require(sdk["protocol"]==PROTOCOL and sdk["sdk"]==SDK_VERSION and sdk["spoof"]==(mode=="exercise") and valid_id(sdk["probe_id"]),"SDK record")
        require(len(sdk["traces"])==2 and {t["kingdom"] for t in sdk["traces"]}=={"falcon","lindworm"},"Kingdom inventory")
        for t in sdk["traces"]:
            gid=t["gateway_request_id"];fresh_id(gid);rid=t["request_id"]
            require(valid_uuid(rid) and t["operation"]=="get_kingdom_status","Receipt identity")
            one(gw,event="gateway_request",request_id=gid,probe_id=sdk["probe_id"],tls_protocol="TLSv1.3",client_verify="SUCCESS",
                client_serial=serial,identity_allowed=1,status=200,upstream_status="200")
            one(mcp,event="oauth_decision",gateway_request_id=gid,decision="allow",reason="verified_identity",
                peer_sha256=peer_hash,client_cert_sha256=client_hash,**identity)
            one(mcp,event="upstream_request",gateway_request_id=gid,peer_sha256=peer_hash,tls="TLSv1.3",status=200,
                client_cert_sha256=client_hash,client_serial=serial,client_identity=SAN)
            one(mcp,event="trusted_tool_receipt",gateway_request_id=gid,receipt_id=rid,kingdom=t["kingdom"],
                operation=t["operation"],client_identity=SAN,client_serial=serial,client_cert_sha256=client_hash,**identity)
            traces.append(t)
    require(trace_chain(traces,mcp,backends),"MCP/backend receipt chain")
    for case,(status,reason) in NEG.items():
        r=results["exercise"]["cases"][case];gid=r["gateway_request_id"];fresh_id(gid);require(r["status"]==status and valid_id(r["probe_id"]),"Denial metadata")
        one(gw,event="gateway_request",request_id=gid,probe_id=r["probe_id"],tls_protocol="TLSv1.3",client_verify="SUCCESS",
            client_serial=serial,identity_allowed=1,status=status,upstream_status=str(status))
        one(mcp,event="oauth_decision",gateway_request_id=gid,decision="deny",reason=reason,status=status,
            peer_sha256=peer_hash,client_cert_sha256=client_hash)
        require(not any(x.get("gateway_request_id")==gid and x.get("event") in ("trusted_tool_receipt","upstream_request") for x in mcp),"Denied request reached application")
        denials.append({"case":case,"request_id":gid,"reason":reason})
    r=results["exercise"]["cases"]["token-without-cert"];gid=r["gateway_id"];fresh_id(gid)
    require(r["kind"]=="HTTP" and r["status"]==403 and r["error"]=="client_certificate_required" and r["tls"]=="TLSv1.3"
        and r["peer_sha256"]==fingerprint(certs["gateway"]),"No-cert proof")
    g=one(gw,event="gateway_request",request_id=gid,probe_id=r["probe_id"],client_verify="NONE",identity_allowed=0,status=403)
    require(g["upstream_status"] in ("-","",None) and not any(x.get("gateway_request_id")==gid for x in mcp),"No-cert request forwarded")
    return {"traces":traces,"oauth_denials":denials,"no_cert_denial_id":gid,"jwks_sha256":keyset["jwks_sha256"]}
def live(g1,g2,g4,cfg,certs,directory,checks,facts):
    from validate_gate01 import kget,run,report_check,ok,Unavailable
    expected=objects(cfg,g1,g2,g4,certs,directory);results={};times={}
    def logs(kind,n,ns):
        r=run(["kubectl","--context",g1.context,"-n",ns,"logs",f"{kind}/{n}","--tail=1200"])
        if r.returncode:raise Unavailable("Logs unavailable")
        return records(r.stdout)
    for group in expected.values():
        for obj in group:
            kind=obj["kind"];n=obj["metadata"]["name"];ns=obj["metadata"]["namespace"]
            if kind=="NetworkPolicy":continue
            def check(kind=kind,n=n,ns=ns,obj=obj):
                actual=kget(g1,kind.lower(),n,ns)
                if kind=="ConfigMap":return actual.get("data")==obj["data"],"Exact public config/source"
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
                require(status.get("succeeded")==1 and not status.get("failed",0) and len(owned)==1 and safe_pod(want["template"]["spec"],owned[0]["spec"]) and subset(want["template"]["metadata"]["labels"],owned[0]["metadata"].get("labels",{})) and spec.get("backoffLimit")==0 and spec.get("activeDeadlineSeconds")==240,"Expected completed Job")
                r=unique(logs("job",n,ns),"gate06-"+mode)
                case_names={"sdk"}|((set(NEG)|{"token-without-cert"}) if mode=="exercise" else set())
                require(r["status"]=="PASS" and r["scope"]=="live" and r["checks"]==dict.fromkeys(case_names|{"direct-network-denied"},"PASS")
                    and set(r["cases"])==case_names and r["gateway_sha256"]==fingerprint(certs["gateway"]) and r["keycloak_sha256"]==fingerprint(certs["keycloak"]),"Probe cases or server fingerprints")
                results[mode]=r;times[mode]=(status["startTime"],status["completionTime"])
                return True,"Completed issuer + mTLS OAuth probe with exact case inventory"
            report_check(checks,kind.lower()+"-"+n,check)
    def inventory(ns):
        r=run(["kubectl","--context",g1.context,"-n",ns,"get","secrets","-o","name"])
        extras={IDNS:{"p10-gate06-realm"},TEST_NS:{"p10-gate06-client-credentials"}}.get(ns,set())
        return r.returncode==0 and set(r.stdout.splitlines())=={"secret/"+n for n in ({n for s,n in SECRETS.values() if s==ns}|extras)},"Expected named Secrets only; no values recorded"
    for ns in (GW_NS,MCP_NS,IDNS,TEST_NS):report_check(checks,"secrets-"+ns,lambda ns=ns:inventory(ns))
    def runtime():
        g=["kubectl","--context",g1.context,"-n",GW_NS,"exec","deployment/mcp-gateway","--","/usr/sbin/nginx"]
        v=run(g+["-v"]);t=run(g+["-t","-c","/etc/p10/config/nginx.conf"])
        k=run(["kubectl","--context",g1.context,"-n",IDNS,"exec","deployment/keycloak","--","/opt/keycloak/bin/kc.sh","--version"])
        return v.returncode==t.returncode==k.returncode==0 and ("nginx version: nginx/"+NGINX_VERSION) in (v.stdout+v.stderr).splitlines() and re.search(r"\b"+re.escape(KC_VERSION)+r"\b",k.stdout+k.stderr) is not None,"NGINX config/version and actual Keycloak version"
    report_check(checks,"runtime-versions",runtime)
    if not ok(checks):return
    def seq():
        first,last=(times[n] for n in ("exercise","after"));parse=lambda s:datetime.fromisoformat(s.replace("Z","+00:00"))
        return first[1]<=last[0] and all(certs[k].not_valid_before_utc<=parse(first[0]) and parse(last[1])<certs[k].not_valid_after_utc for k in ("client","gateway","upstream-client","mcp-server","keycloak")),"Actual sequence within certificate windows"
    report_check(checks,"sequence",seq)
    def correlation():
        facts.update(correlate(results,logs("deployment","mcp-gateway",GW_NS),logs("deployment","mcp-server",MCP_NS),
                  {k:logs("deployment",k,"p10-"+k) for k in ("falcon","lindworm")},certs,directory))
        return True,"Four authenticated tool receipts and eight exact denial cases matched through logs"
    report_check(checks,"oauth-cross-hop-correlation",correlation)
def main():
    p=argparse.ArgumentParser();add_args(p);p.add_argument("--report",required=True);a=p.parse_args()
    checks=[];facts={};config_hash=None
    try:
        g1,g2,g4,cfg,certs,directory,facts=guard(a,checks,live=True);config_hash=digest(a.config)
        facts.update({"run_id":cfg.run_id,"issuer":ISSUER,"leaf_fingerprints":{k:fingerprint(certs[k]) for k in ("client","gateway","upstream-client","mcp-server","keycloak")},"directory_sha256":digest(a.directory)})
        if all(c["status"]=="PASS" for c in checks):live(g1,g2,g4,cfg,certs,directory,checks,facts)
    except Exception as exc:checks.append({"check":"validation","status":"INCONCLUSIVE","detail":type(exc).__name__+"; inspect locally"})
    status="FAIL" if any(c["status"]=="FAIL" for c in checks) else "PASS" if checks and all(c["status"]=="PASS" for c in checks) else "INCONCLUSIVE"
    path=Path(a.report);path.parent.mkdir(parents=True,exist_ok=True)
    if path.exists() or path.with_suffix(path.suffix+".sha256").exists():raise SystemExit("New evidence filename required")
    path.write_text(json.dumps({"project":"Project10","gate":"06","phase":"live","status":status,"timestamp":now().isoformat(),
        "config_sha256":config_hash,"gate05_evidence_sha256":facts.get("gate05_evidence_sha256"),"facts":facts,"checks":checks},indent=2)+"\n")
    path.with_suffix(path.suffix+".sha256").write_text(digest(path)+"  "+path.name+"\n")
    for c in checks:print(c["status"],c["check"],c["detail"])
    print("Gate06:",status);return 0 if status=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
