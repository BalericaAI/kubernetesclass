#!/usr/bin/env python3
"""Read-only cluster and evidence verification. Never reads Secret data from API."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import re
import sys
import uuid
from gate04_common import *
# Import acceptance predicate without requiring MCP locally from the probe image.
# The host has the same pinned SDK in requirements.txt, Gate02 code on path after guard.
HEX32=re.compile(r"^[a-f0-9]{32}$")
RAW_CASES={"trusted-transport","no-certificate","untrusted-issuer","expired-certificate",
           "spoofed-header-no-certificate","wrong-server-hostname","tls12-rejected","wrong-host-header","non-browser-origin"}
CASE_NAMES=RAW_CASES|{"sdk-tools","direct-mcp-denied"}

def records(stdout):
    out=[]
    for line in stdout.splitlines():
        try:r=json.loads(line)
        except ValueError:continue
        if isinstance(r,dict):out.append(r)
    return out
def unique(records,probe):
    rs=[r for r in records if r.get("probe")==probe]
    require(len(rs)==1,"Missing/ambiguous probe record")
    return rs[0]
def no_upstream(r):return r.get("upstream_status") in ("-","",None)
def positive_log(r,serial):
    return (r.get("tls_protocol")=="TLSv1.3" and r.get("client_verify")=="SUCCESS" and r.get("client_serial","").upper()==serial.upper()
            and r.get("identity_allowed")==1)
def valid_id(s):return isinstance(s,str) and bool(HEX32.fullmatch(s))
def valid_uuid(s):
    try:return str(uuid.UUID(s,version=4))==s
    except (ValueError,TypeError,AttributeError):return False

def raw_acceptable(case,r,gw_hash):
    # Keep independent and explicit; compare expected rejection category, not arbitrary non-200.
    k=r.get("kind")
    if case=="wrong-server-hostname":return k=="VERIFY_REJECT" and r.get("verify_code")==62
    if case=="tls12-rejected":return k=="TLS_REJECT" and r.get("reason") in {"TLSV1_ALERT_PROTOCOL_VERSION","UNSUPPORTED_PROTOCOL"}
    if k=="HTTP":
        if r.get("peer_sha256")!=gw_hash or r.get("tls")!="TLSv1.3" or not valid_id(r.get("gateway_id")):return False
        status=r.get("status")
        if case=="trusted-transport":return status==200
        if case in ("no-certificate","spoofed-header-no-certificate"):return status==403 and r.get("error")=="client_certificate_required"
        if case in ("untrusted-issuer","expired-certificate"):return status==403 and r.get("error")=="client_certificate_invalid"
        if case=="wrong-host-header":return status==421
        if case=="non-browser-origin":return status==403
    if k=="TLS_REJECT":
        if r.get("peer_sha256") not in (None,gw_hash):return False
        reason=r.get("reason")
        if case in ("no-certificate","spoofed-header-no-certificate"):return reason=="TLSV13_ALERT_CERTIFICATE_REQUIRED"
        if case=="untrusted-issuer":return reason in {"TLSV1_ALERT_UNKNOWN_CA","SSLV3_ALERT_BAD_CERTIFICATE","SSLV3_ALERT_CERTIFICATE_UNKNOWN","TLSV1_ALERT_CERTIFICATE_UNKNOWN"}
        if case=="expired-certificate":return reason in {"SSLV3_ALERT_CERTIFICATE_EXPIRED","TLSV1_ALERT_CERTIFICATE_EXPIRED"}
    return False

def check_raw_log(case,r,logs,serial,gw_hash,expired_serial=None):
    if not valid_id(r.get("probe_id")) or not raw_acceptable(case,r,gw_hash):return False
    matches=[x for x in logs if x.get("probe_id")==r["probe_id"]]
    if r["kind"]!="HTTP":return not matches
    if len(matches)!=1:return False
    a=matches[0]
    if a.get("request_id")!=r.get("gateway_id") or a.get("status")!=r["status"] or a.get("tls_protocol")!="TLSv1.3":return False
    if case=="trusted-transport":return positive_log(a,serial) and a.get("upstream_status")=="200"
    if not no_upstream(a):return False
    if case in ("wrong-host-header","non-browser-origin"):return positive_log(a,serial)
    if a.get("identity_allowed")!=0:return False
    verify=a.get("client_verify","")
    if case in ("no-certificate","spoofed-header-no-certificate"):return verify=="NONE"
    if case=="expired-certificate":
        return verify.startswith("FAILED:") and "expir" in verify.lower() and (expired_serial is None or a.get("client_serial","").upper()==expired_serial.upper())
    if case=="untrusted-issuer":return verify.startswith("FAILED:") and any(s in verify.lower() for s in ("self-signed","issuer","unable to verify","untrusted"))
    return False

def verify_sdk_record(r,logs,serial):
    if r.get("protocol")!=PROTOCOL or r.get("sdk")!=SDK_VERSION or not valid_id(r.get("probe_id")):return False
    relevant=[x for x in logs if x.get("probe_id")==r["probe_id"]]
    if len(relevant)<4 or sum(x.get("upstream_status")=="200" for x in relevant)<4:return False
    if not all(positive_log(x,serial) and valid_id(x.get("request_id")) and x.get("status") in (200,202,405)
               and x.get("upstream_status")==str(x["status"]) for x in relevant):return False
    if len({x["request_id"] for x in relevant})!=len(relevant):return False
    traces=r.get("traces",[])
    return (len(traces)==2 and {x.get("kingdom") for x in traces}=={"falcon","lindworm"} and
            all(set(x)=={"request_id","operation","kingdom"} and valid_uuid(x["request_id"]) and x["operation"]=="get_kingdom_status" for x in traces))

def trace_chain(traces,mcp,backends):
    if len(traces)!=4 or len({x.get("request_id") for x in traces})!=4:return False
    for t in traces:
        rid=t["request_id"];k=t["kingdom"];op=t["operation"]
        m=[x for x in mcp if x.get("request_id")==rid]
        b=[(kingdom,x) for kingdom,rs in backends.items() for x in rs if x.get("request_id")==rid]
        if len(m)!=2 or len(b)!=1 or any(x.get("kingdom")!=k or x.get("operation")!=op for x in m):return False
        if {(x.get("event"),x.get("outcome"),x.get("reason")) for x in m}!={("tool_dispatch","attempt","gate02_simulation_only"),("tool_decision","success","validated_receipt")}:return False
        kingdom,x=b[0]
        if (kingdom,x.get("event"),x.get("operation"),x.get("kingdom"),x.get("outcome"),x.get("reason"))!=(k,"backend_operation",op,k,"success","simulated"):return False
    return True

def live(g1,g2,cfg,certs,checks,facts):
    from validate_gate01 import kget,run,report_check,Unavailable,ok
    expected=objects(cfg,g1,g2,certs)
    probe_results={};times={}
    def logs(kind,name,ns):
        r=run(["kubectl","--context",g1.context,"-n",ns,"logs",f"{kind}/{name}","--tail=500"])
        if r.returncode:raise Unavailable("Expected logs unavailable")
        return records(r.stdout)
    for group in expected.values():
        for obj in group:
            kind=obj["kind"];name=obj["metadata"]["name"];ns=obj["metadata"]["namespace"]
            if kind=="NetworkPolicy":continue
            def check(kind=kind,name=name,ns=ns,obj=obj):
                current=kget(g1,kind.lower(),name,ns)
                if kind=="ConfigMap":return current.get("data")==obj["data"],"Exact config or public trust/probe source"
                want=obj["spec"];spec=current["spec"];status=current.get("status",{})
                if kind=="Service":return subset(want,spec) and not spec.get("externalIPs") and not any(p.get("nodePort") for p in spec["ports"]),"Private 443→8443 ClusterIP"
                if not safe_pod(want["template"]["spec"],spec["template"]["spec"]):return False,"Unexpected image, command, SA, secret mounts or hardening"
                pods=kget(g1,"pods",ns=ns)["items"]
                if kind=="Deployment":
                    labels=want["selector"]["matchLabels"]
                    selected=[p for p in pods if subset(labels,p["metadata"].get("labels",{})) and not p["metadata"].get("deletionTimestamp")]
                    good=(len(selected)==1 and safe_pod(want["template"]["spec"],selected[0]["spec"]) and
                          subset(want["template"]["metadata"]["annotations"],selected[0]["metadata"].get("annotations",{})) and
                          any(c.get("type")=="Ready" and c.get("status")=="True" for c in selected[0]["status"].get("conditions",[])))
                    return (good and spec["selector"]==want["selector"] and spec["replicas"]==1
                        and status.get("updatedReplicas")==status.get("readyReplicas")==1 and
                        status.get("observedGeneration")==current["metadata"]["generation"]), "One current ready restricted pinned gateway Pod"
                mode=want["template"]["spec"]["containers"][0]["args"][0]
                if status.get("succeeded")!=1 or status.get("failed",0) or not status.get("startTime") or not status.get("completionTime"):return False,"Job not successfully completed"
                owned=[p for p in pods if any(o.get("uid")==current["metadata"]["uid"] for o in p["metadata"].get("ownerReferences",[]))]
                if (len(owned)!=1 or not safe_pod(want["template"]["spec"],owned[0]["spec"])
                        or not subset(want["template"]["metadata"]["labels"],owned[0]["metadata"].get("labels",{}))
                        or spec.get("backoffLimit")!=0 or spec.get("activeDeadlineSeconds")!=180):
                    return False,"Job identity or admitted Pod differs"
                r=unique(logs("job",name,ns),"gate04-"+mode)
                expected_checks=CASE_NAMES if mode=="exercise" else {"gateway-from-unapproved-pod"} if mode=="denied" else {"trusted-transport","sdk-tools"}
                good=(r.get("scope")=="live" and r.get("status")=="PASS" and r.get("checks")==dict.fromkeys(expected_checks,"PASS"))
                if mode!="denied":good=good and r.get("gateway_sha256")==fingerprint(certs["gateway"])
                probe_results[mode]=r;times[mode]=(status["startTime"],status["completionTime"])
                return good,"Expected independent live probe results"
            report_check(checks,kind.lower()+"-"+name,check)
    def secret_names(ns,expected):
        r=run(["kubectl","--context",g1.context,"-n",ns,"get","secrets","-o","name"])
        if r.returncode:raise Unavailable("Secret metadata inventory unavailable")
        return set(r.stdout.splitlines())=={"secret/"+s for s in expected},"Expected only named leaf credential secrets; no Secret payloads collected"
    report_check(checks,"gateway-leaf-secret-inventory",lambda:secret_names(GW_NS,{GW_SECRET}))
    report_check(checks,"probe-leaf-secret-inventory",lambda:secret_names(TEST_NS,{CLIENT_SECRET,EXPIRED_SECRET}))
    def nginx_runtime():
        version=run(["kubectl","--context",g1.context,"-n",GW_NS,"exec","deployment/"+DEP,"--","/usr/sbin/nginx","-v"])
        test=run(["kubectl","--context",g1.context,"-n",GW_NS,"exec","deployment/"+DEP,"--","/usr/sbin/nginx","-t","-c","/etc/p10/config/nginx.conf"])
        return (version.returncode==0 and ("nginx version: nginx/"+NGINX_VERSION) in (version.stdout+version.stderr).splitlines() and test.returncode==0,
                "Actual NGINX version and active mounted config syntax/credential load test")
    report_check(checks,"nginx-runtime-config",nginx_runtime)
    if not ok(checks):return
    def sequence():
        a,b,c=(times[k] for k in ("exercise","denied","after"))
        parse=lambda x:datetime.fromisoformat(x.replace("Z","+00:00"))
        good=a[1]<=b[0] and b[1]<=c[0] and certs["expired"].not_valid_after_utc<parse(a[0])
        for leaf in (certs["client"],certs["gateway"]):
            good=good and leaf.not_valid_before_utc<=parse(a[0]) and parse(c[1])<leaf.not_valid_after_utc
        return good,"Trusted exercise before denied network probe and trusted final exercise; actual leaf validity windows"
    report_check(checks,"negative-sequence-and-validity",sequence)
    gwlogs=[x for x in logs("deployment",DEP,GW_NS) if x.get("event")=="gateway_request"]
    serial=serial_hex(certs["client"]);old=serial_hex(certs["expired"]);gw_hash=fingerprint(certs["gateway"])
    all_ids=set();traces=[]
    for mode in ("exercise","after"):
        r=probe_results[mode];cs=r.get("cases",{})
        names=RAW_CASES if mode=="exercise" else {"trusted-transport"}
        report_check(checks,mode+"-case-inventory",lambda cs=cs,names=names:(set(cs)==names|{"sdk-tools"},"Expected precise raw and SDK case inventory"))
        for name in sorted(names):
            def raw(name=name,cs=cs,mode=mode):
                item=cs[name];pid=item.get("probe_id")
                good=pid not in all_ids and check_raw_log(name,item,gwlogs,serial,gw_hash,old)
                all_ids.add(pid)
                if good:
                    # Safe metadata, no raw requests, data or credentials.
                    facts.setdefault("raw_cases",{})[mode+"-"+name]={k:item[k] for k in ("probe_id","kind","gateway_id","status","reason","verify_code") if k in item}
                return good,"Expected precise TLS rejection or HTTP denial with no upstream; success records matched"
            report_check(checks,mode+"-"+name,raw)
        def sdk(cs=cs,mode=mode):
            item=cs["sdk-tools"];pid=item.get("probe_id")
            good=pid not in all_ids and verify_sdk_record(item,gwlogs,serial)
            all_ids.add(pid)
            if good:
                traces.extend(item["traces"])
                facts.setdefault("sdk_probe_ids",{})[mode]=pid
            return good,"Actual SDK initialize/list/two read-only calls passed through verified gateway"
        report_check(checks,mode+"-sdk-audit",sdk)
    def cross():
        good=trace_chain(traces,logs("deployment","mcp-server",MCP_NS),
              {k:logs("deployment",k,"p10-"+k) for k in ("falcon","lindworm")})
        if good:facts["mcp_trace_ids"]=traces
        return good,"Four unique tool receipts match MCP dispatch/decision and correct separate backend"
    report_check(checks,"cross-service-trace-correlation",cross)

def main():
    p=argparse.ArgumentParser();add_args(p);p.add_argument("--report",required=True);a=p.parse_args()
    checks=[];facts={};config_hash=None
    try:
        g1,g2,cfg,certs,facts=guard(a,checks,live=True);config_hash=digest(a.config)
        facts.update({"image":cfg.image,"run_id":cfg.run_id,"nginx_version":NGINX_VERSION,"gateway_sha256":fingerprint(certs["gateway"]),
                      "client_sha256":fingerprint(certs["client"]),"expired_sha256":fingerprint(certs["expired"]),
                      "fresh_client_serial":serial_hex(certs["client"]),"expired_client_serial":serial_hex(certs["expired"])})
        if all(c["status"]=="PASS" for c in checks):live(g1,g2,cfg,certs,checks,facts)
    except Exception as exc:checks.append({"check":"validation","status":"INCONCLUSIVE","detail":type(exc).__name__+"; inspect locally"})
    status="FAIL" if any(c["status"]=="FAIL" for c in checks) else "PASS" if checks and all(c["status"]=="PASS" for c in checks) else "INCONCLUSIVE"
    path=Path(a.report);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps({"project":"Project10","gate":"04","phase":"live","status":status,"timestamp":now().isoformat(),
        "config_sha256":config_hash,"gate03_evidence_sha256":facts.get("gate03_evidence_sha256"),"facts":facts,"checks":checks},indent=2)+"\n")
    path.with_suffix(path.suffix+".sha256").write_text(digest(path)+"  "+path.name+"\n")
    for c in checks:print(c["status"],c["check"],c["detail"])
    print("Gate04:",status);return 0 if status=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
