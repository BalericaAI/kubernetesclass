#!/usr/bin/env python3
"""Independent live evidence validator. Read-only cluster/API calls; no Secret values or keys returned."""
import argparse,re,hashlib
from datetime import datetime,timedelta
from gate08_common import *
from rotation_contracts import check_edge,check_crl,facts as cert_facts,digest_spki,ROTATE_SECONDS
from validate_gate04 import records,valid_id,valid_uuid
from gateway_probe import acceptable
from bao_api import Bao
def at(s):return datetime.fromisoformat(s.replace("Z","+00:00"))
def one(rows,**fields):
    found=[r for r in rows if subset(fields,r)]
    require(len(found)==1,"Missing/ambiguous exact event");return found[0]
def select(rows,event):return [r for r in rows if r.get("event")==event]
def correlate(results,gw,mcp,backends,certs,directory,revision,fault,crl_bytes,fetch_cert):
    all_spki=set();all_serial=set();all_cert=set();gids=set();dids=set();rids=set();approved=[];denied=[];generations=[]
    peer_sha=fingerprint(certs["upstream-client"]);ca=certs["client_ca"]
    one(mcp,event="upstream_tls_policy",client_certificate_required=True,tls_min="TLSv1_3",tls_max="TLSv1_3",server_name=MCP_HOST,
        server_sha256=fingerprint(certs["mcp-server"]),approved_peer_sha256=peer_sha)
    keyset=one(mcp,event="oauth_keyset")["jwks_sha256"];require(re.fullmatch("[a-f0-9]{64}",keyset) is not None,"JWKS hash")
    def fresh(gid):require(valid_id(gid) and gid!="f"*32 and gid not in gids,"Repeated gateway ID");gids.add(gid)
    def match_trace(t,cert,p):
        gid=t["gateway_request_id"];fresh(gid);require(valid_id(t["probe_id"]),"Probe ID")
        k=t["kingdom"];tool="get_kingdom_status";identity={"oauth_client":p.client_id,"oauth_subject":p.subject}
        edge={"client_serial":serial_hex(cert),"client_cert_sha256":fingerprint(cert),"client_identity":p.san}
        one(gw,event="gateway_request",request_id=gid,probe_id=t["probe_id"],tls_protocol="TLSv1.3",client_verify="SUCCESS",client_serial=serial_hex(cert),identity_allowed=1,status=200,upstream_status="200")
        one(mcp,event="edge_certificate_verified",gateway_request_id=gid,spki_sha256=digest_spki(cert),peer_sha256=peer_sha,**edge)
        one(mcp,event="oauth_decision",gateway_request_id=gid,decision="allow",reason="verified_identity",peer_sha256=peer_sha,client_cert_sha256=fingerprint(cert),**identity)
        one(mcp,event="upstream_request",gateway_request_id=gid,peer_sha256=peer_sha,tls="TLSv1.3",status=200,**edge)
        base={"gateway_request_id":gid,"policy_revision":revision,"tool":tool,"resource":{"kingdom":k,"kind":"kingdom","target":"status"},**identity}
        allow=t["expected"]=="allow";d=one(mcp,event="policy_decision",allow=allow,reason="explicit_grant" if allow else "default_deny",**base)
        did=d["decision_id"];require(valid_uuid(did) and did not in dids,"Repeated policy ID");dids.add(did)
        if allow:
            rid=t["receipt_id"];require(valid_uuid(rid) and rid not in rids,"Repeated receipt ID");rids.add(rid)
            one(mcp,event="policy_dispatch",decision_id=did,**base)
            one(mcp,event="policy_receipt",decision_id=did,receipt_id=rid,**base)
            one(mcp,event="tool_dispatch",request_id=rid,operation=tool,kingdom=k,outcome="attempt")
            one(mcp,event="tool_decision",request_id=rid,operation=tool,kingdom=k,outcome="success")
            one(backends[k],event="backend_operation",request_id=rid,operation=tool,kingdom=k,outcome="success",reason="simulated")
            approved.append({"gateway_request_id":gid,"decision_id":did,"receipt_id":rid,"serial":serial_hex(cert)})
        else:
            require(t["decision_id"]==did and not any(x.get("decision_id")==did and x.get("event") in ("policy_dispatch","policy_receipt") for x in mcp),"Policy denial dispatched")
            denied.append({"gateway_request_id":gid,"decision_id":did,"reason":"default_deny","serial":serial_hex(cert)})
    def match_edge_deny(rec,cert,p,reason,status):
        t=rec["result"];gid=t["gateway_request_id"];fresh(gid)
        require(t["status"]==status and t["reason"]==reason and valid_id(t["probe_id"]),"Edge deny")
        one(gw,event="gateway_request",request_id=gid,probe_id=t["probe_id"],tls_protocol="TLSv1.3",client_verify="SUCCESS",client_serial=serial_hex(cert),identity_allowed=1,status=status,upstream_status=str(status))
        one(mcp,event="edge_certificate_reject",gateway_request_id=gid,reason=reason,status=status,peer_sha256=peer_sha,
            spki_sha256=digest_spki(cert),client_cert_sha256=fingerprint(cert),client_serial=serial_hex(cert),client_identity=p.san)
        require(not any(x.get("gateway_request_id")==gid and x.get("event") in ("oauth_decision","upstream_request","policy_decision","policy_dispatch","policy_receipt") for x in mcp),"Rejected edge reached app")
        denied.append({"gateway_request_id":gid,"reason":reason,"serial":serial_hex(cert)})
    for actor,mode in (("falcon","rotate"),("lindworm","rotate"),("falcon","recover")):
        rows=results[actor,mode];expected=4 if mode=="rotate" else 1
        principal=next(p for p in directory.principals if p.client_id==ACTORS[actor][0]);cert_by={};act_by={}
        one(rows,event="gate08_result",status="PASS",direct_mcp_denied=True)
        require(len(select(rows,"rotation_activated"))==len(select(rows,"rotation_proof"))==expected,"Generation inventory")
        if mode=="rotate":one(rows,event="acl_denials",cross_role=403,foreign_cn=403)
        for i in range(expected):
            a=one(rows,event="rotation_activated",generation=i);b=one(rows,event="rotation_proof",generation=i,principal=principal.model_dump(),jwks_sha256=keyset)
            stamp=at(a["at"]);proof=at(b["at"])
            if i==0:start=stamp
            require(type(a["elapsed_s"]) in (float,int) and abs(a["elapsed_s"]-i*ROTATE_SECONDS)<=25 and abs((stamp-start).total_seconds()-a["elapsed_s"])<=10,"Actual five-minute cadence")
            if i:require(270<=(stamp-act_by[i-1]).total_seconds()<=330,"Consecutive rotation timing")
            require(re.fullmatch(r"[0-9A-F]{2,64}",a["serial"]) and len(a["serial"])%2==0,"Serial format")
            cert=fetch_cert(a["serial"])
            check_edge(cert,ca,principal.san,at=stamp)
            require(stamp<=proof<cert.not_valid_after_utc and (proof-stamp).total_seconds()<=60,"Actual proof during valid window")
            for k,v in cert_facts(cert).items():require(a[k]==b[k]==v,"Issuer public cert vs observed record")
            s,h,sp=serial_hex(cert),fingerprint(cert),digest_spki(cert)
            require(s not in all_serial and h not in all_cert and sp not in all_spki,"Certificate or SPKI reused")
            all_serial.add(s);all_cert.add(h);all_spki.add(sp);cert_by[i]=cert;act_by[i]=stamp
            traces=b["traces"]
            require([(t["kingdom"],t["expected"]) for t in traces]==[(actor,"allow"),("lindworm" if actor=="falcon" else "falcon","deny")],"Per-generation policy test")
            for t in traces:match_trace(t,cert,principal)
            generations.append({"actor":actor,"mode":mode,"generation":i,"activated_at":a["at"],"elapsed_s":a["elapsed_s"],**cert_facts(cert)})
        if mode=="rotate":
            overlaps=select(rows,"overlap_proof");require({r["generation"] for r in overlaps}==({0,2} if actor=="falcon" else {0}) and len(overlaps)==(2 if actor=="falcon" else 1),"Overlap inventory")
            for rec in overlaps:
                i=rec["generation"];cert=cert_by[i]
                require(act_by[i+1]<=at(rec["at"])<cert.not_valid_after_utc and rec["principal"]==principal.model_dump() and all(rec[k]==v for k,v in cert_facts(cert).items()),"Overlap timing/identity")
                require(len(rec["traces"])==1 and rec["traces"][0]["expected"]=="allow" and rec["traces"][0]["kingdom"]==actor,"Overlap actual allow")
                match_trace(rec["traces"][0],cert,principal)
            e=one(rows,event="expiry_proof",generation=0);cert=cert_by[0]
            require(at(e["at"])>cert.not_valid_after_utc and all(e[k]==v for k,v in cert_facts(cert).items()) and acceptable("expired-certificate",e["result"],fingerprint(certs["gateway"])),"Expiry test")
            t=e["result"]
            if t["kind"]=="HTTP":
                gid=t["gateway_id"];fresh(gid)
                r=one(gw,event="gateway_request",request_id=gid,probe_id=t["probe_id"],status=403)
                require(r.get("client_verify","").startswith("FAILED:") and "expired" in r["client_verify"].lower() and r.get("upstream_status") in ("-","",None) and not any(x.get("gateway_request_id")==gid for x in mcp),"Expired request forwarded")
                denied.append({"gateway_request_id":gid,"reason":"certificate_expired","serial":serial_hex(cert)})
            else:denied.append({"reason":"certificate_expired_tls_alert","serial":serial_hex(cert)})
            if actor=="falcon":
                r=one(rows,event="revocation_proof",generation=2);cert=cert_by[2]
                require(at(r["at"])<cert.not_valid_after_utc and all(r[k]==v for k,v in cert_facts(cert).items()),"Revoked while still valid")
                ready=one(rows,event="revocation_ready",generation=2)
                require(at(ready["at"]).timestamp()<=fault["revocation_time"]+1<=at(r["at"]).timestamp()+1 and fault["revoked"]==cert_facts(cert),"Operator revocation sequence")
                require(hashlib.sha256(crl_bytes).hexdigest()==fault["crl_sha256"],"CRL hash")
                crl=check_crl(crl_bytes,ca,at=at(fault["revoked_at"]))
                require(crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None,"Signed CRL membership")
                match_edge_deny(r,cert,principal,"certificate_revoked",403)
                o=one(rows,event="outage_proof",generation=3,issuance_failed=True,no_new_activation=True);cert=cert_by[3]
                ready=one(rows,event="outage_ready",generation=3)
                require(at(r["at"])<=at(ready["at"])<=at(fault["cut_at"])<=at(o["at"])<=at(fault["restored_at"]) and at(o["at"])<cert.not_valid_after_utc and fault["outage_gateway_id"]==o["result"]["gateway_request_id"],"Outage order")
                match_edge_deny(o,cert,principal,"revocation_status_unavailable",503)
        else:require(start>=at(fault["restored_at"]),"Recovery occurred before restoration")
    for evt,key,expected in (("policy_decision","decision_id",dids),("policy_dispatch","decision_id",{r["decision_id"] for r in approved}),("policy_receipt","receipt_id",rids),("tool_dispatch","request_id",rids)):
        actual=[r.get(key) for r in mcp if r.get("event")==evt]
        require(len(actual)==len(expected) and set(actual)==expected,"Unexpected observed dispatch inventory")
    require(len(generations)==9 and len(approved)==12 and len(dids)==21 and len(denied)==13,"Expected totals")
    return {"generations":generations,"consecutive_spki_changes_per_identity":3,"distinct_public_keys":9,
        "allowed_receipts":approved,"denials":denied,"policy_calls":21,"revoked_serial":fault["revoked"]["serial"],
        "crl_sha256":fault["crl_sha256"],"jwks_sha256":keyset}
def live(g1,g2,g4,cfg,prior,g7cfg,certs,directory,checks,facts,a):
    from validate_gate01 import kget,run,report_check,ok,Unavailable
    expected=objects(cfg,g1,g2,g4,prior,g7cfg,certs,directory);results={};times={}
    def logs(kind,n,ns):
        r=run(["kubectl","--context",g1.context,"-n",ns,"logs",kind+"/"+n,"--tail=-1"])
        if r.returncode:raise Unavailable("Logs unavailable")
        return records(r.stdout)
    for group in expected.values():
        for obj in group:
            kind=obj["kind"];n=obj["metadata"]["name"];ns=obj["metadata"]["namespace"]
            if kind=="NetworkPolicy":continue
            def check(obj=obj,kind=kind,n=n,ns=ns):
                cur=kget(g1,kind.lower(),n,ns)
                if kind=="ConfigMap":return cur.get("data")==obj["data"] and cur.get("immutable") is True,"Exact immutable public config"
                if kind=="ServiceAccount":return cur.get("automountServiceAccountToken") is False,"Separate tokenless service account"
                spec=cur["spec"];want=obj["spec"];status=cur.get("status",{})
                if kind=="Service":return subset(want,spec) and not spec.get("externalIPs") and not any(p.get("nodePort") for p in spec["ports"]),"Private Service"
                require(safe_pod(want["template"]["spec"],spec["template"]["spec"]),"Pod template mismatch")
                pods=kget(g1,"pods",ns=ns)["items"]
                if kind=="Deployment":
                    ls=want["selector"]["matchLabels"];selected=[p for p in pods if subset(ls,p["metadata"].get("labels",{})) and not p["metadata"].get("deletionTimestamp")]
                    good=(len(selected)==1 and safe_pod(want["template"]["spec"],selected[0]["spec"]) and
                        subset(want["template"]["metadata"].get("annotations",{}),selected[0]["metadata"].get("annotations",{})) and
                        any(c.get("type")=="Ready" and c.get("status")=="True" for c in selected[0]["status"].get("conditions",[])) and
                        len(selected[0]["status"].get("containerStatuses",[]))==1 and selected[0]["status"]["containerStatuses"][0]["restartCount"]==0)
                    return good and spec["selector"]==want["selector"] and spec["replicas"]==1 and status.get("updatedReplicas")==status.get("readyReplicas")==1 and status.get("observedGeneration")==cur["metadata"]["generation"],"Ready restricted workload with exact digest"
                actor,mode,run_id=want["template"]["spec"]["containers"][0]["args"];key=(actor,mode)
                owned=[p for p in pods if any(o.get("uid")==cur["metadata"]["uid"] for o in p["metadata"].get("ownerReferences",[]))]
                require(status.get("succeeded")==1 and not status.get("failed",0) and len(owned)==1 and safe_pod(want["template"]["spec"],owned[0]["spec"]) and subset(want["template"]["metadata"]["labels"],owned[0]["metadata"].get("labels",{})) and spec.get("backoffLimit")==0 and spec.get("activeDeadlineSeconds")==want["activeDeadlineSeconds"],"Expected completed Job")
                rows=logs("job",n,ns)
                allowed_events={"acl_denials","rotation_activated","rotation_proof","overlap_proof","expiry_proof","revocation_ready","revocation_proof","outage_ready","outage_proof","gate08_result"}
                require(rows and all(r.get("event") in allowed_events and r.get("actor")==actor and r.get("mode")==mode and r.get("run_id")==cfg.run_id for r in rows),"Probe event binding")
                one(rows,event="gate08_result",status="PASS",direct_mcp_denied=True)
                times[key]=(at(status["startTime"]),at(status["completionTime"]));results[key]=rows
                require(all(times[key][0]-timedelta(seconds=2)<=at(r["at"])<=times[key][1]+timedelta(seconds=2) for r in rows),"Probe event outside Job")
                return True,"Exact completed rotation Job and live log"
            report_check(checks,kind.lower()+"-"+n,check)
    for ns in (GW_NS,MCP_NS,IDNS,PNS,TEST_NS):
        def inventory(ns=ns):
            r=run(["kubectl","--context",g1.context,"-n",ns,"get","secrets","-o","name"])
            extras={"p10-gate06-realm"} if ns==IDNS else {"p10-gate08-"+actor+"-enrollment" for actor in ACTORS} if ns==TEST_NS else set()
            return r.returncode==0 and set(r.stdout.splitlines())=={"secret/"+n for n in ({n for s,n in SECRETS.values() if s==ns}|extras)},"Scoped named Secrets only"
        report_check(checks,"secret-names-"+ns,inventory)
    def runtime():
        cmds=[(GW_NS,"mcp-gateway",["/usr/sbin/nginx","-v"],NGINX_VERSION),(IDNS,"keycloak",["/opt/keycloak/bin/kc.sh","--version"],KC_VERSION),(PNS,"opa-pdp",["/opa","version"],OPA_VERSION)]
        for ns,dep,args,ver in cmds:
            r=run(["kubectl","--context",g1.context,"-n",ns,"exec","deployment/"+dep,"--",*args])
            require(r.returncode==0 and re.search(r"\b"+re.escape(ver)+r"\b",r.stdout+r.stderr),"Runtime version")
        r=run(["kubectl","--context",g1.context,"-n",GW_NS,"exec","deployment/mcp-gateway","--","/usr/sbin/nginx","-t","-c","/etc/p10/config/nginx.conf"])
        require(r.returncode==0,"NGINX config")
        return True,"NGINX, Keycloak, OPA actual versions and NGINX config"
    report_check(checks,"runtime",runtime)
    if not ok(checks):return
    def evidence():
        fault=json.loads(Path(a.fault_report).read_bytes());require(fault["status"]=="PASS" and fault["run_id"]==cfg.run_id,"Actual fault controller evidence")
        require(times["falcon","recover"][0]+timedelta(seconds=1)>=at(fault["restored_at"]) and times["lindworm","rotate"][1]<=at(fault["cut_at"]),"Ordered fault/recovery Jobs")
        first=min(t[0] for t in times.values());last=max(t[1] for t in times.values())
        require(all(certs[k].not_valid_before_utc<=first and last<certs[k].not_valid_after_utc for k in SECRETS),"Fixed infrastructure TLS valid throughout")
        with Bao(Path(a.public)/"bootstrap-root.crt",a.listener_cert) as bao:
            bao.health()
            def fetch_cert(serial):
                slug=":".join(serial[i:i+2].lower() for i in range(0,len(serial),2))
                return x509.load_pem_x509_certificate(bao.get("pki-client/cert/"+slug,token="")["data"]["certificate"].encode())
            facts.update(correlate(results,logs("deployment","mcp-gateway",GW_NS),logs("deployment","mcp-server",MCP_NS),
              {k:logs("deployment",k,"p10-"+k) for k in ACTORS},certs,directory,facts["policy_revision"],fault,Path(a.crl).read_bytes(),fetch_cert))
        return True,"Actual OpenBao cert records, 9 distinct SPKIs, stable OAuth subject and policy, expiry/revocation/outage/recovery, exact observed dispatch"
    report_check(checks,"rotation-issuer-handshake-evidence",evidence)
def main():
    p=argparse.ArgumentParser();add_args(p)
    for n in ("report","fault-report","crl"):p.add_argument("--"+n,required=True)
    a=p.parse_args();checks=[];facts={};config_hash=None
    try:
        g1,g2,g4,cfg,prior,g7cfg,certs,directory,facts=guard(a,checks,live=True);config_hash=digest(a.config)
        facts.update({"run_id":cfg.run_id,"directory_sha256":digest(a.directory),"leaf_fingerprints":{k:fingerprint(certs[k]) for k in SECRETS}})
        if all(c["status"]=="PASS" for c in checks):live(g1,g2,g4,cfg,prior,g7cfg,certs,directory,checks,facts,a)
    except Exception as exc:checks.append({"check":"validation","status":"INCONCLUSIVE","detail":type(exc).__name__+"; inspect locally"})
    status="FAIL" if any(c["status"]=="FAIL" for c in checks) else "PASS" if checks and all(c["status"]=="PASS" for c in checks) else "INCONCLUSIVE"
    path=Path(a.report);path.parent.mkdir(parents=True,exist_ok=True)
    if path.exists() or path.with_suffix(path.suffix+".sha256").exists():raise SystemExit("New evidence path required")
    path.write_text(json.dumps({"project":"Project10","gate":"08","phase":"live","status":status,"timestamp":now().isoformat(),
      "config_sha256":config_hash,"gate07_evidence_sha256":facts.get("gate07_evidence_sha256"),"facts":facts,"checks":checks},indent=2)+"\n")
    path.with_suffix(path.suffix+".sha256").write_text(digest(path)+"  "+path.name+"\n")
    for c in checks:print(c["status"],c["check"],c["detail"])
    print("Gate08:",status);return 0 if status=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
