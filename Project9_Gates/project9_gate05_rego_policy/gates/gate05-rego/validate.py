#!/usr/bin/env python3
"""Read-only policy release validation; never calls backend operations or writes OPA data."""
from __future__ import annotations
import argparse
import datetime as dt
import shutil
import sys
import uuid
import xml.etree.ElementTree as ET
from dataclasses import asdict
from gate05_common import *
sys.path.insert(0,str(ROOT/"policies/release"))
from release_gate05 import load5,run_suite
sys.path.pop(0)
sys.path.insert(0,str(ROOT/"tests/integration"))
import gate05_policy_probe as api
sys.path.pop(0)
r5=module("gate05_renderer",Path(__file__).with_name("render.py"))

def expected_records(records,mode,run_id,revision):
    expected=api.cases(mode)
    if not isinstance(records,list) or len(records)!=len(expected): return False,"Incomplete or unexpected matrix"
    for record,case in zip(records,expected):
        name,_,_,_,_,status,kind=case
        if (not isinstance(record,dict) or set(record)!={"run_id","case_id","http_status","observed","revision"}
            or record["run_id"]!=run_id or record["case_id"]!=name or type(record["http_status"]) is not int
            or record["http_status"]!=status or record["observed"]!=kind or record["revision"]!=(revision if kind=="revision" else None)):
            return False,"Unexpected decision/status/revision in fixed case "+name
    return True,f"{len(records)} exact cases matched"

class Gate05(g4.Gate04):
    def __init__(self,lab,p2,p3,c4,c5,phase,evidence,token,previous,current,plan,cli):
        super().__init__(lab,p2,p3,c4,phase,evidence,token,current,plan,None,cli)
        self.c5=c5; self.previous=previous; self.old=None; self.new=None; self.raw4=None; self.raw5=None; self.previous_evidence=None
    def prerequisite(self):
        self.token=read_token(self.token_path)
        self.ca=ca_path(self.gate_cfg).read_text()
        self.old,self.raw4=previous_release.load_release(self.gate_cfg,self.token,self.previous)
        self.previous_evidence,self.accepted=accepted4(self.evidence,self.cfg,self.p2,self.p3,self.gate_cfg,self.c5,self.old)
        self.new,self.raw5=load5(self.gate_cfg,self.c5,self.old,self.raw4,self.release_path)
        self.release,self.raw=(self.new,self.raw5) if self.phase=="final" else (self.old,self.raw4)
        self.objects=g4.renderer.runtime_objects(self.cfg,self.gate_cfg,self.release,self.raw)
        return True,"Accepted Gate 04 final, existing credential and reviewed successor match"
    def local_policy(self):
        run_suite(self.raw5,self.gate_cfg["opa_version"],self.opa_cli)
        return True,"Pinned OPA strict check, independent matrix, API regressions and two unsafe mutations"
    def continuity(self):
        old=self.previous_evidence["object_uids"]
        if any(self.object_uids.get(k)!=old[k] for k in ("deployment","service","serviceaccount")):
            return False,"Runtime object identity changed"
        # Preserve the old immutable CM, not a name-only rollback.
        original=g4.renderer.runtime_objects(self.cfg,self.gate_cfg,self.old,self.raw4)["opa-config.yaml"]
        cm=self.kj("get","configmap",self.old["configmap_name"],"-n",NS,"-o","json")
        if (g4.object_uid(cm,original)!=old["configmap"] or cm.get("immutable") is not True or cm.get("data")!=self.raw4
            or cm.get("binaryData") or g1.get(cm,"metadata","annotations","daneel.lab/policy-revision")!=self.old["revision"]):
            return False,"Rollback ConfigMap missing or changed"
        if self.phase=="final":
            if self.object_uids["configmap"]==old["configmap"] or set(self.replica_uids.values()) & set(self.previous_evidence["replica_uids"].values()):
                return False,"Expected new ConfigMap and new replicas for successor revision"
        elif self.object_uids["configmap"]!=old["configmap"]:
            return False,"Previous release ConfigMap UID changed"
        return True,"Persistent object UIDs unchanged and exact rollback release retained"
    def inventory5(self):
        for kind,name,ns in [("configmap",self.new["configmap_name"],NS),("pod",PROBE5,PROBE_NS),
                                  ("serviceaccount",PROBE5,PROBE_NS),("secret",TOKEN5,PROBE_NS)]:
            if self.kt("get",kind,name,"-n",ns,"--ignore-not-found","-o","name"):
                return False,"Successor or temporary object already exists; reconcile before deployment"
        return True,"New ConfigMap and temporary probe names unused"
    def service_probe(self):
        self.plan=r5.load_plan(self.plan_path,self.cfg,self.gate_cfg,self.c5,self.new,self.previous_evidence["object_uids"]["deployment"])
        sa_exp,p_exp=r5.probe_objects5(self.cfg,self.p2,self.release,self.ca,self.plan["probe_run_id"])
        sa=self.kj("get","serviceaccount",PROBE5,"-n",PROBE_NS,"-o","json")
        self.object_uids["probe-serviceaccount"]=g4.object_uid(sa,sa_exp)
        if sa.get("automountServiceAccountToken") is not False: return False,"Probe API credential enabled"
        p=self.kj("get","pod",PROBE5,"-n",PROBE_NS,"-o","json")
        self.probe_uid=g4.object_uid(p,p_exp)
        if not g4.safe_pod(p.get("spec",{}),p_exp["spec"]) or g1.get(p,"status","phase")!="Succeeded":
            return False,"Service probe spec/state does not match plan"
        s=g1.get(p,"status","containerStatuses",default=[])
        if len(s)!=1 or s[0].get("name")!="probe" or s[0].get("restartCount",0)!=0 or g1.get(s[0],"state","terminated","exitCode")!=0:
            return False,"Probe did not finish successfully"
        finished=dt.datetime.fromisoformat(g1.get(s[0],"state","terminated","finishedAt").replace("Z","+00:00"))
        age=(dt.datetime.now(dt.timezone.utc)-finished).total_seconds()
        if age < -60 or age>self.gate_cfg["maximum_probe_age_minutes"]*60: return False,"Probe expired"
        raw=self.kt("logs",PROBE5,"-n",PROBE_NS,"-c","probe","--limit-bytes=32768")
        if len(raw.encode())>=32000: raise g1.CheckError("Probe log truncated")
        records=[json.loads(line) for line in raw.splitlines()]
        ok,msg=expected_records(records,"service",self.plan["probe_run_id"],self.release["revision"])
        if ok: self.events.extend(dict(x,target="service",pod_uid=self.probe_uid) for x in records)
        return ok,msg
    def replica_tests(self):
        mode="replica" if self.phase=="final" else "rollback"
        for name,uid in sorted(self.replica_uids.items()):
            run=str(uuid.uuid4())
            with g4.tunnel(self,name):
                records=api.run(service_host(self.cfg),self.gate_cfg["local_https_port"],self.ca,self.token,self.release["revision"],mode,run,tunnel=True)
            if g1.get(self.kj("get","pod",name,"-n",NS,"-o","json"),"metadata","uid")!=uid:
                return False,"Replica changed while checking"
            ok,msg=expected_records(records,mode,run,self.release["revision"])
            if not ok: return False,msg
            self.events.extend(dict(x,target="replica",pod_uid=uid) for x in records)
        return True,f"{2*len(api.cases(mode))} per-replica fixed HTTPS cases, exact revision"
    def stable5(self):
        before=dict(self.object_uids); pods=dict(self.replica_uids); endpoints=list(self.endpoint_uids)
        ok,_=self.live_runtime()
        if not ok or self.object_uids!=before: return False,"Runtime objects changed during tests"
        ok,_=self.ready_replicas()
        if not ok or self.replica_uids!=pods or self.endpoint_uids!=endpoints: return False,"Endpoint or replica changed during tests"
        ok,_=self.continuity()
        if not ok: return False,"Rollback or persistent objects changed during tests"
        if self.phase=="final":
            p=self.kj("get","pod",PROBE5,"-n",PROBE_NS,"-o","json")
            s=self.kj("get","serviceaccount",PROBE5,"-n",PROBE_NS,"-o","json")
            if g1.get(p,"metadata","uid")!=self.probe_uid or g1.get(s,"metadata","uid")!=before["probe-serviceaccount"]:
                return False,"Temporary probe identity changed"
        return True,"Runtime, replicas, endpoints and rollback source stable"
    def run(self):
        checks=[
          ("G05-01","Accepted earlier release","TM-014 TM-015",self.prerequisite),
          ("G05-02","Required CLIs","TM-031",lambda:(all(shutil.which(x) for x in ("kubectl","gcloud",self.opa_cli)),"CLI availability")),
          ("G05-03","Real policy and mutation regressions","TM-013 TM-015",self.local_policy),
          ("G05-04","Approved context","TM-031",self.context_matches),
          ("G05-05","Approved HTTPS API endpoint","TM-031",self.local_endpoint),
          ("G05-06","Approved GCP project","TM-031",self.gcp_project),
          ("G05-07","Approved GKE identity","TM-031",lambda:self.cloud_identity(self.gke())),
          ("G05-08","Kube-system UID","TM-031",self.kube_identity),
          ("G05-09","Kubernetes version","TM-026",self.version),
          ("G05-10","Namespace UIDs","TM-006 TM-031",self.namespaces),
          ("G05-11","No ordinary external exposure","TM-003 TM-012",self.exposure),
          ("G05-12","Exact live release/security","TM-014 TM-015",self.live_runtime),
          ("G05-13","Replicas and endpoint UIDs","TM-014",self.ready_replicas),
          ("G05-14","Persistent objects and retained rollback","TM-014 TM-031",self.continuity)]
        if self.phase=="preflight": checks.append(("G05-15","Unused deployment/probe names","TM-031",self.inventory5))
        if self.phase=="final": checks.append(("G05-16","Fresh Service DNS HTTPS matrix","TM-003 TM-014",self.service_probe))
        checks.extend([("G05-17","Every replica tested","TM-010 TM-013 TM-014",self.replica_tests),
                       ("G05-18","Stable release and endpoints","TM-014 TM-031",self.stable5)])
        for ident,title,threat,fn in checks:
            if not self.check(ident,title,threat,fn): return
        self.add("G05-M01","Manual review","TM-013 TM-015 TM-031","REVIEW","Review matrix, approval, quiescence, credential access, rollback and cleanup.",False)
        self.add("G05-M02","Enforcement","TM-004 TM-005 TM-010","DEFERRED","PDP not yet on gateway operation path; no claim of backend enforcement.",False)

def required(phase):
    return {f"G05-{n:02}" for n in range(1,15)}|{"G05-17","G05-18"}|({"G05-15"} if phase=="preflight" else {"G05-16"} if phase=="final" else set())

def report(v):
    run_id=f"gate05-{v.cfg['lab_id']}-{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"
    out=v.evidence/run_id; out.mkdir(parents=True,exist_ok=False)
    rs=[asdict(x) for x in v.results]; mandatory=[x for x in rs if x["mandatory"]]
    status="FAIL" if any(x["status"]=="FAIL" for x in mandatory) else "PASS" if required(v.phase).issubset({x["check_id"] for x in mandatory if x["status"]=="PASS"}) and all(x["status"]=="PASS" for x in mandatory) else "INCONCLUSIVE"
    meta={"run_id":run_id,"gate":"05","phase":v.phase,"jira_epic":"KONG-6","lab_id":v.cfg["lab_id"],"timestamp":g1.utc(),
          "gate04_run_id":v.c5["gate04_run_id"],"lab_config_sha256":config_hash(v.cfg),"gate04_config_sha256":config_hash(v.gate_cfg),
          "gate05_config_sha256":config_hash(v.c5),"opa_image":v.gate_cfg["opa_image"],"opa_version":v.gate_cfg["opa_version"],
          "policy_revision":v.release["revision"] if v.release else None,"previous_revision":v.old["revision"] if v.old else None,
          "object_uids":v.object_uids,"namespace_uids":v.namespace_uids,"replica_uids":v.replica_uids,"ready_endpoint_uids":v.endpoint_uids,
          "probe_run_id":v.plan["probe_run_id"] if v.plan else None,"probe_pod_uid":v.probe_uid,"api_cases":len(v.events),
          "manual_signoff_required":True,"validator_sha256":sha(Path(__file__).read_bytes())}
    (out/"run-metadata.json").write_text(json.dumps(meta,indent=2)+"\n")
    (out/"gate-results.json").write_text(json.dumps({"status":status,"checks":rs,"manual_signoff_required":True},indent=2)+"\n")
    (out/"gate-report.md").write_text(f"# Gate 05 validation\n\nRun: {run_id}\n\nPhase: {v.phase}\n\nAutomated status: **{status}**\n\nHuman signoff required. This is PDP decision evidence, not enforcement.\n\n| Check | Status | Detail |\n|---|---|---|\n"+"\n".join(f"|{x['check_id']}|{x['status']}|{x['detail']}|" for x in rs)+"\n")
    (out/"sanitized-events.jsonl").write_text("".join(json.dumps(x,separators=(",",":"))+"\n" for x in v.events))
    suite=ET.Element("testsuite",name="gate05",tests=str(len(rs)),failures=str(sum(x["status"]=="FAIL" for x in rs)),errors=str(sum(x["status"]=="INCONCLUSIVE" for x in rs)),skipped=str(sum(x["status"] in {"REVIEW","DEFERRED"} for x in rs)))
    for x in rs:
        elem=ET.SubElement(suite,"testcase",name=x["check_id"],classname="gate05")
        if x["status"]!="PASS": ET.SubElement(elem,{"FAIL":"failure","INCONCLUSIVE":"error","REVIEW":"skipped","DEFERRED":"skipped"}[x["status"]],message=x["detail"])
    ET.ElementTree(suite).write(out/"junit.xml",encoding="utf-8",xml_declaration=True)
    (out/"sha256-manifest.txt").write_text("".join(f"{sha((out/n).read_bytes())}  {n}\n" for n in sorted(FILES5)))
    print(f"Automated {v.phase}: {status}; human acceptance required. Evidence: {out}")
    return {"PASS":0,"FAIL":1,"INCONCLUSIVE":2}[status]

def main():
    p=argparse.ArgumentParser(description=__doc__); args5(p)
    p.add_argument("--phase",choices=("preflight","final","rollback"),required=True)
    p.add_argument("--plan",type=Path,default=ROOT/"build/gate05/manifests/plan.json")
    a=p.parse_args()
    try: lab,p2,p3,c4,c5=configs5(a)
    except (OSError,ValueError,TypeError,g1.ConfigError): print("Invalid reviewed config",file=sys.stderr); return 2
    v=Gate05(lab,p2,p3,c4,c5,a.phase,a.evidence_dir,a.token,a.previous_release,a.release,a.plan,a.opa_cli)
    try: v.run()
    except (OSError,ValueError,TypeError,KeyError,AttributeError,g1.CheckError): v.add("G05-ERR","Validation error","TM-031","INCONCLUSIVE","Validation failed safely; diagnose without exposing secrets.")
    try: return report(v)
    except OSError: print("Evidence write failed",file=sys.stderr); return 2
if __name__=="__main__": sys.exit(main())
