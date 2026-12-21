#!/usr/bin/env python3
"""Authorized operator on isolated lab: revoke one observed old leaf and isolate only Gate08 PKI ingress."""
import argparse,sys,time,hashlib,re
from getpass import getpass
from gate08_common import *
from rotation_contracts import check_edge,check_crl,CRL_PATH,facts as cert_facts
from bao_api import Bao
from pki_contracts import write_new
sys.path.insert(0,str(BASE/"gate01/scripts"))
from gate01_common import read_config
from validate_gate01 import run,kget
from validate_gate04 import records
def one(rows,event,cfg,generation=None):
    r=[r for r in rows if r.get("event")==event and r.get("actor")=="falcon" and r.get("mode")=="rotate"
       and r.get("run_id")==cfg.run_id and (generation is None or r.get("generation")==generation)]
    require(len(r)<=1,"Duplicate checkpoint")
    return r[0] if r else None
def main():
    p=argparse.ArgumentParser()
    for n in ("gate01-config","config","public","listener-cert","rendered","output","crl-output"):p.add_argument("--"+n,required=True)
    a=p.parse_args();g1,_=read_config(a.gate01_config);cfg=Gate08Settings.model_validate_json(Path(a.config).read_bytes())
    expected=policies(cfg,g1)["02-bao-ingress.json"];manifest=Path(a.rendered)/"02-bao-ingress.json"
    require(json.loads(manifest.read_bytes())=={"apiVersion":"v1","kind":"List","items":expected},"Unexpected fault scope")
    require(not Path(a.output).exists() and not Path(a.crl_output).exists(),"New evidence paths")
    def k(*args):
        r=run(["kubectl","--context",g1.context,*args]);require(r.returncode==0,"kubectl action failed");return r.stdout
    require(k("config","current-context").strip()==g1.context,"Context mismatch")
    def check_ingress():
        for obj in expected:
            require(kget(g1,"networkpolicy",obj["metadata"]["name"],PKINS)["spec"]==obj["spec"],"Policy drift")
    def name_(actor):return "p10-gate08-"+actor+"-rotate-"+cfg.run_id
    jobs=json.loads((Path(a.rendered)/"07-rotate.json").read_bytes())["items"]
    for want in jobs:
        n=want["metadata"]["name"];cur=kget(g1,"job",n,TEST_NS)
        require(safe_pod(want["spec"]["template"]["spec"],cur["spec"]["template"]["spec"]) and subset(want["spec"]["template"]["metadata"]["labels"],cur["spec"]["template"]["metadata"]["labels"]),"Unexpected rotation Job")
    require(input("Type EXERCISE-GATE08 to revoke only the verified obsolete Falcon leaf and temporarily block lab PKI ingress: ")=="EXERCISE-GATE08","Cancelled")
    check_ingress()
    def logs():
        r=run(["kubectl","--context",g1.context,"-n",TEST_NS,"logs","job/"+name_("falcon"),"--tail=-1"])
        return records(r.stdout) if r.returncode==0 else []
    def wait(event,limit,generation=None):
        end=time.monotonic()+limit
        while time.monotonic()<end:
            rr=logs();checkpoint=one(rr,event,cfg,generation)
            if checkpoint:return checkpoint,rr
            status=kget(g1,"job",name_("falcon"),TEST_NS)["status"]
            require(not status.get("failed") and not status.get("succeeded"),"Falcon Job ended before checkpoint")
            time.sleep(2)
        raise ValueError("Checkpoint timeout")
    cert_ca=loadcrt(Path(a.public)/"pki-client.crt")
    with Bao(Path(a.public)/"bootstrap-root.crt",a.listener_cert,getpass("Authorized OpenBao operator token: ")) as bao:
        bao.health()
        print("Waiting for four real rotations (about 15 minutes)...",flush=True)
        ready,rows=wait("revocation_ready",1260,2)
        activation=one(rows,"rotation_activated",cfg,2);overlap=one(rows,"overlap_proof",cfg,2)
        require(activation and overlap and all(ready[k]==activation[k]==overlap[k] for k in ("serial","cert_sha256","spki_sha256","not_after")),"Unconfirmed obsolete leaf")
        require(re.fullmatch(r"[0-9A-F]{2,64}",ready["serial"]) and len(ready["serial"])%2==0,"Serial shape")
        serial=":".join(ready["serial"][i:i+2].lower() for i in range(0,len(ready["serial"]),2))
        d=bao.get("pki-client/cert/"+serial,token="")["data"];cert=x509.load_pem_x509_certificate(d["certificate"].encode())
        check_edge(cert,cert_ca,ACTORS["falcon"][1])
        require(all(ready[k]==v for k,v in cert_facts(cert).items()),"Issuer record mismatch")
        require((cert.not_valid_after_utc-now()).total_seconds()>20,"Obsolete leaf is too close to expiry")
        r=bao.post("pki-client/revoke",{"serial_number":serial})["data"]
        require(isinstance(r.get("revocation_time"),int) and r["revocation_time"]>0,"Revocation result")
        require(bao.get("pki-client/crl/rotate")["data"]["success"] is True,"CRL rebuild")
        raw=bao.client.get(CRL_PATH);raw.raise_for_status();crl=check_crl(raw.content,cert_ca)
        require(crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None,"Revocation not in signed CRL")
        write_new(a.crl_output,raw.content)
        event={"run_id":cfg.run_id,"revoked":cert_facts(cert),"revoked_at":now().isoformat(),"revocation_time":r["revocation_time"],
               "crl_sha256":hashlib.sha256(raw.content).hexdigest(),"status":"FAIL"}
    print("Previous Falcon leaf revoked; waiting for actual request rejection...",flush=True)
    _,rows=wait("outage_ready",100,3);require(one(rows,"revocation_proof",cfg,2) is not None,"No revocation proof")
    end=time.monotonic()+35
    while not kget(g1,"job",name_("lindworm"),TEST_NS)["status"].get("succeeded"):
        require(time.monotonic()<end,"Lindworm not complete; do not disrupt it");time.sleep(2)
    check_ingress()
    cut=False
    try:
        cut=True # restoration attempted even after partially successful delete
        k("delete","-f",str(manifest))
        actual=kget(g1,"networkpolicy",ns=PKINS)["items"]
        require({x["metadata"]["name"] for x in actual}=={"default-deny"},"Unexpected ingress remains")
        event["cut_at"]=now().isoformat()
        print("Only Gate08 lab PKI ingress isolated; waiting for fail-closed proof...",flush=True)
        denied,_=wait("outage_proof",110,3)
        require(denied["issuance_failed"] is True and denied["no_new_activation"] is True,"Outage check")
        event["outage_gateway_id"]=denied["result"]["gateway_request_id"]
        event["status"]="PASS"
    finally:
        if cut:
            k("apply","-f",str(manifest));check_ingress();event["restored_at"]=now().isoformat()
        write_new(a.output,(json.dumps(event,indent=2)+"\n").encode())
    print("Reviewed ingress restored; run recovery Job now.",flush=True)
if __name__=="__main__":
    try:main()
    except Exception as exc:print("Fault exercise stopped:",type(exc).__name__,"Verify normal policy restoration; do not bypass security.",file=sys.stderr);sys.exit(1)
