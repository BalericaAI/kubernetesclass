#!/usr/bin/env python3
"""Live acceptance: read cluster inventory, issue synthetic leaves, test actual TLS.
NOT read-only on OpenBao: temporary tokens/certificates are created and revoked.
No private values written to the evidence file.
"""
import argparse
import hashlib
import json
from pathlib import Path
from getpass import getpass
from pki_contracts import *
from gate03_common import add_args,guard,objects,digest,NS,LABELS
from bao_api import Bao,BaoError,public_inputs,issue,safe_token
from tls_proof import proofs

def subset(want,actual):
    if isinstance(want,dict):return isinstance(actual,dict) and all(k in actual and subset(v,actual[k]) for k,v in want.items())
    if isinstance(want,list):return isinstance(actual,list) and len(want)==len(actual) and all(subset(a,b) for a,b in zip(want,actual))
    return want==actual

def cluster_checks(g1,cfg,checks):
    from validate_gate01 import kget,report_check,run
    expected=objects(cfg)
    for items in expected.values():
        for item in items:
            kind=item["kind"];name=item["metadata"]["name"]
            def check(kind=kind,name=name,item=item):
                current=kget(g1,kind.lower(),name,NS)
                if kind=="ConfigMap":return current["data"]==item["data"],"Exact TLS-only Raft and declarative audit configuration"
                spec=current["spec"];want=item["spec"]
                if kind=="PersistentVolumeClaim":
                    return subset(want,spec) and current["status"]["phase"]=="Bound","Bound private PD claim with expected storage class"
                if kind=="Service":
                    return subset(want,spec) and not spec.get("externalIPs") and not any(p.get("nodePort") for p in spec["ports"]),"Private HTTPS ClusterIP"
                def pod_ok(a):
                    expected_pod=want["template"]["spec"]
                    return (subset(expected_pod,a) and not a.get("initContainers") and not a.get("ephemeralContainers") and
                            not any(a.get(k) for k in ("hostNetwork","hostPID","hostIPC")) and
                            not a["containers"][0]["securityContext"].get("privileged"))
                pods=[p for p in kget(g1,"pods",ns=NS)["items"] if all(p["metadata"].get("labels",{}).get(k)==v for k,v in LABELS.items()) and not p["metadata"].get("deletionTimestamp")]
                good=(len(pods)==1 and pod_ok(pods[0]["spec"]) and any(c.get("type")=="Ready" and c.get("status")=="True" for c in pods[0]["status"].get("conditions",[])))
                status=current.get("status",{})
                return (good and pod_ok(spec["template"]["spec"]) and spec["replicas"]==1 and
                        spec["selector"]==want["selector"] and status.get("readyReplicas")==1 and status.get("updatedReplicas")==1 and
                        status.get("observedGeneration")==current["metadata"]["generation"]), "One ready exact digest, restricted pod, no token, only listener TLS secret and PVC"
            report_check(checks,kind+"-"+name,check)
    def secret_inventory():
        r=run(["kubectl","--context",g1.context,"-n",NS,"get","secrets","-o","name"])
        if r.returncode:raise ValueError("Secret metadata unavailable")
        return set(r.stdout.splitlines())=={"secret/openbao-listener-tls"},"Expected secret name inventory; absence of all possible root-key copies cannot be proved"
    report_check(checks,"secret-metadata-inventory",secret_inventory)

def record(checks,name,condition,detail):
    checks.append({"check":name,"status":"PASS" if condition else "FAIL","detail":detail})

def role_matches(p,actual):
    desired=role(p)
    for k,v in desired.items():
        got=actual.get(k)
        if k in ("ttl","max_ttl"):
            if got in (LEAF_SECONDS,"1800","30m","30m0s"):continue
            return False
        elif k=="not_before_duration":
            if got in (30,"30","30s"):continue
            return False
        elif isinstance(v,list) and not v:
            if got in (None,[],""):continue
        if got!=v:return False
    # Extra usages not explicitly allowed, no role override.
    return not actual.get("ext_key_usage") and not actual.get("ext_key_usage_oids") and actual.get("issuer_ref","default")=="default"

def inspect_bao(bao,root,issuers,checks):
    health=bao.health()
    record(checks,"bao-health-version",health["version"]==VERSION,"Pinned active initialized/unsealed OpenBao; verified TLS1.3")
    peers=bao.get("sys/storage/raft/configuration")["data"]["config"]["servers"]
    record(checks,"raft-single-voter",len(peers)==1 and peers[0].get("leader") is True and peers[0].get("voter") is True,
           "One Raft voter for the lab, not HA")
    audit=bao.get("sys/audit")["data"]["p10-pki-audit/"]
    opts=audit.get("options",{})
    record(checks,"audit-device",audit.get("type")=="file" and opts.get("file_path")=="/openbao/data/pki-audit.log" and opts.get("log_raw","false")=="false",
           "Protected declarative audit device configured; audit records not collected into evidence")
    for mount,issuer in issuers.items():
        info=bao.get(mount+"/issuer/default")["data"]
        chosen=x509.load_pem_x509_certificate(info["certificate"].encode())
        keys=bao.request("LIST",mount+"/keys")["data"]["keys"]
        ids=bao.request("LIST",mount+"/issuers")["data"]["keys"]
        known=[]
        for ref in ids:
            d=bao.get(mount+"/issuer/"+ref)["data"]
            crt=x509.load_pem_x509_certificate(d["certificate"].encode())
            known.append((fingerprint(crt),d.get("key_id") or ""))
        good=(fingerprint(chosen)==fingerprint(issuer) and len(keys)==1 and info.get("key_id")==keys[0] and
              (fingerprint(issuer),keys[0]) in known and all(
                (f==fingerprint(issuer) and kid==keys[0]) or (f==fingerprint(root) and not kid) for f,kid in known))
        record(checks,mount+"-issuer-key-inventory",good,"Default intermediate matches offline-signed public cert; single internal issuing key, no root signing key on mount")
    for p in PROFILES.values():
        record(checks,p.role+"-role",role_matches(p,bao.get(p.mount+"/roles/"+p.role)["data"]),
            "Expected name, purpose, curve configuration and bounded validity; no wildcard")
        actual=bao.get("sys/policies/acl/"+p.policy)["data"]["policy"]
        record(checks,p.role+"-acl",actual.strip()==policy(p).strip(),"Exact CSR sign path and constrained required request parameters")

def exercise_bao(bao,root,issuers,checks,facts):
    issued={}
    for slug,p in PROFILES.items():
        with safe_token(bao,p) as token:
            k,cert=issue(bao,p,token,issuers[p.mount])
            issued[slug]=(k,cert)
            facts.setdefault("certificates",{})[slug]={"fingerprint_sha256":fingerprint(cert),
                  "spki_sha256":hashlib.sha256(spki(cert.public_key())).hexdigest(),
                  "serial":format(cert.serial_number,"x"),"expires":cert.not_valid_after_utc.isoformat(),
                  "issuer":p.issuer_cn,"san":p.cn}
            record(checks,slug+"-valid-leaf",True,"Actual CSR signing returned matching P-384 leaf, exact SAN/EKU, bounded lifetime")
            other=SERVER if p==CLIENT else CLIENT
            request=sign_body(p,make_csr(key(),p.cn))
            cases={
                "without-token":(p.path,request,"",(403,)),
                "other-issuer-role":(other.path,sign_body(other,make_csr(key(),other.cn)),token,(403,)),
                "wrong-name":(p.path,{**request,"common_name":"unapproved.invalid"},token,(403,)),
                "long-ttl":(p.path,{**request,"ttl":"24h"},token,(403,)),
                "extra-san":(p.path,{**request,"alt_names":"unapproved.invalid"},token,(403,)),
                "extra-ip":(p.path,{**request,"ip_sans":"127.0.0.1"},token,(403,)),
                "missing-cn":(p.path,{k:v for k,v in request.items() if k!="common_name"},token,(403,)),
                "issue-private-key":(p.mount+"/issue/"+p.role,{"common_name":p.cn,"ttl":LEAF_TTL},token,(403,)),
                "sign-verbatim":(p.mount+"/sign-verbatim",request,token,(403,)),
                "alternate-issuer-path":(p.mount+"/issuer/default/sign/"+p.role,request,token,(403,)),
                "smaller-curve":(p.path,sign_body(p,make_csr(ec.generate_private_key(ec.SECP256R1()),p.cn)),token,(400,403)),
            }
            for case,(path,body,auth,status) in cases.items():
                record(checks,slug+"-deny-"+case,bao.denied(path,body,auth,status),
                       "Actual API negative test; only expected denial accepted")
            # Malicious CSR extensions must either be rejected or ignored; inspect returned cert.
            bad_key=key();bad_csr=make_csr(bad_key,"unapproved.invalid",[x509.DNSName("unapproved.invalid"),x509.IPAddress(ip_address("127.0.0.1"))])
            try:
                _,_=issue(bao,p,token,issuers[p.mount],bad_key,bad_csr)
                good=True
            except BaoError as exc:good=exc.code in (400,403)
            except ValueError:good=False
            record(checks,slug+"-csr-injection",good,"Untrusted CSR names cannot change exact returned leaf SAN/CN")
        # Actual revoked token test; must fail even though it had permission before.
        record(checks,slug+"-revoked-token",bao.denied(p.path,request,token,(403,)),"Ephemeral token revoked and no longer able to issue")
    for check,good in proofs(root,issuers,issued["gateway"],issued["client"]).items():
        record(checks,check,good,"Real local TLS1.3 handshake using freshly issued OpenBao certificates")
def main():
    p=argparse.ArgumentParser();add_args(p)
    for flag in ("bootstrap-ca","listener-cert","public","report"):p.add_argument("--"+flag,required=True)
    a=p.parse_args();checks=[];facts={};config_hash=None
    try:
        g1,cfg,facts=guard(a,checks);config_hash=digest(a.config)
        if all(c["status"]=="PASS" for c in checks):cluster_checks(g1,cfg,checks)
        if all(c["status"]=="PASS" for c in checks):
            root,issuers=public_inputs(a.public)
            facts.update({"image":cfg.image,"storage_class":cfg.storage_class,
                "openbao_version":VERSION,"public_root_sha256":fingerprint(root),
                "issuing_ca_sha256":{m:fingerprint(c) for m,c in issuers.items()}})
            record(checks,"offline-root-chain",True,"Public root self signature, two distinct P-384 pathLen=0 intermediates")
            with Bao(a.bootstrap_ca,a.listener_cert) as bao:
                require(input("Type PROJECT10-PKI to issue and revoke temporary test credentials: ")=="PROJECT10-PKI","Cancelled")
                bao.token=getpass("Authorized PKI admin token (not stored): ")
                inspect_bao(bao,root,issuers,checks)
                if all(c["status"]=="PASS" for c in checks):exercise_bao(bao,root,issuers,checks,facts)
    except Exception as exc:checks.append({"check":"validation","status":"INCONCLUSIVE","detail":type(exc).__name__+"; inspect locally"})
    status="FAIL" if any(c["status"]=="FAIL" for c in checks) else "PASS" if checks and all(c["status"]=="PASS" for c in checks) else "INCONCLUSIVE"
    out=Path(a.report);out.parent.mkdir(parents=True,exist_ok=True)
    payload={"project":"Project10","gate":"03","phase":"live","status":status,
        "timestamp":now().isoformat(),"config_sha256":config_hash,"gate02_evidence_sha256":facts.get("gate02_evidence_sha256"),
        "facts":facts,"checks":checks}
    out.write_text(json.dumps(payload,indent=2)+"\n")
    out.with_suffix(out.suffix+".sha256").write_text(digest(out)+"  "+out.name+"\n")
    for c in checks:print(c["status"],c["check"],c["detail"])
    print("Gate 03:",status)
    return 0 if status=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
