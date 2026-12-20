#!/usr/bin/env python3
"""Read-only stage validation; checks every replica and prior acceptance evidence."""
from __future__ import annotations
import argparse
import datetime as dt
import shutil
import uuid
import xml.etree.ElementTree as ET
from dataclasses import asdict
from gate06_common import *
sys.path.insert(0,str(ROOT/"policies/release"))
from release_gate06 import load6,run_suite6
sys.path.pop(0)
sys.path.insert(0,str(ROOT/"tests/integration"))
import gate06_iam_probe as api
sys.path.pop(0)
r6=module("gate06_renderer",Path(__file__).with_name("render.py"))

def required(phase):
    ids={f"G06-{n:02}" for n in range(1,15)}|{"G06-17","G06-18"}
    if phase=="preflight": ids.add("G06-15")
    if phase in ("baseline","revoked","final"): ids.add("G06-16")
    return ids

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

class Gate06(g4.Gate04):
    def __init__(self,a,lab,p2,p3,c4,c5,c6):
        super().__init__(lab,p2,p3,c4,a.phase,a.evidence_dir,a.token,a.release_dir,None,None,a.opa_cli)
        self.a=a; self.c5=c5; self.c6=c6; self.old=None; self.raw5=None; self.releases={}; self.history=[]; self.accepted5=None
        self.variant={"baseline":"baseline","revoked":"revoked","final":"restored"}.get(self.phase)
        self.previous_run=a.previous_run
        self.plan_dir=a.manifests
    def stage_evidence(self,run,phase):
        if not isinstance(run,str) or not run.startswith(f"gate06-{self.cfg['lab_id']}-"):
            raise g1.CheckError("Expected passing predecessor Gate 06 run ID")
        meta=verify_run(self.evidence,run,FILES6,required(phase))
        variant={"baseline":"baseline","revoked":"revoked"}.get(phase)
        rel=self.releases[variant][0] if variant else self.old
        expected={"gate":"06","phase":phase,"lab_id":self.cfg["lab_id"],"gate05_run_id":self.c6["gate05_run_id"],
            "lab_config_sha256":config_hash(self.cfg),"gate04_config_sha256":config_hash(self.gate_cfg),
            "gate05_config_sha256":config_hash(self.c5),"gate06_config_sha256":config_hash(self.c6),
            "opa_image":self.gate_cfg["opa_image"],"opa_version":self.gate_cfg["opa_version"],
            "policy_revision":rel["revision"],"previous_revision":rel.get("previous_revision"),"iam_version":rel.get("iam_version"),"iam_sha256":rel.get("iam_sha256"),
            "api_cases":148 if variant else 136}
        if any(meta.get(k)!=v for k,v in expected.items()) or any(meta.get("namespace_uids",{}).get(k)!=self.accepted[k] for k in (NS,PROBE_NS)):
            raise g1.CheckError("Predecessor evidence does not match reviewed stage/config")
        snapshot_checks(meta)
        if any(meta["object_uids"][k]!=self.accepted5["object_uids"][k] for k in ("deployment","service","serviceaccount")):
            raise g1.CheckError("Predecessor persistent object identity differs")
        if variant:
            if not probe.canonical_uuid(meta.get("probe_run_id")) or not probe.canonical_uuid(meta.get("probe_pod_uid")):
                raise g1.CheckError("Predecessor probe identity missing")
        else:
            if meta["object_uids"]["configmap"]!=self.accepted5["object_uids"]["configmap"] or meta.get("previous_run_id") is not None:
                raise g1.CheckError("Preflight evidence does not match original immutable release")
        older={"revoked":"baseline","baseline":"preflight"}.get(phase)
        if older: self.stage_evidence(meta.get("previous_run_id"),older)
        self.history.append((variant,meta))
        return meta
    def prerequisite(self):
        self.token,self.old,self.raw5,self.accepted5,self.accepted=chain(self.a,self.cfg,self.p2,self.p3,self.gate_cfg,self.c5,self.c6)
        self.ca=ca_path(self.gate_cfg).read_text()
        self.releases=load6(self.gate_cfg,self.c5,self.c6,self.old,self.raw5,self.release_path)
        self.release,self.raw=self.releases[self.variant] if self.variant else (self.old,self.raw5)
        self.objects=g4.renderer.runtime_objects(self.cfg,self.gate_cfg,self.release,self.raw)
        previous={"baseline":"preflight","revoked":"baseline","final":"revoked"}.get(self.phase)
        if previous: self.stage_evidence(self.previous_run,previous)
        elif self.previous_run is not None: raise g1.CheckError("Unexpected predecessor run")
        return True,"Accepted Gate 05, validated IAM sources, immutable release chain and required predecessor evidence"
    def local_policy(self):
        run_suite6(self.releases,self.gate_cfg["opa_version"],self.opa_cli)
        return True,"Real pinned OPA regression, revocation/restoration, malformed IAM and compiled mutations checked"
    def continuity6(self):
        oldids=self.accepted5["object_uids"]
        if any(self.object_uids.get(k)!=oldids[k] for k in ("deployment","service","serviceaccount")):
            return False,"Persistent runtime identity changed"
        retained=[(self.old,self.raw5,oldids["configmap"])]
        for variant,meta in self.history:
            if variant:
                release,raw=self.releases[variant]
                retained.append((release,raw,meta["object_uids"]["configmap"]))
        for rel,raw,uid in retained:
            expected=g4.renderer.runtime_objects(self.cfg,self.gate_cfg,rel,raw)["opa-config.yaml"]
            cm=self.kj("get","configmap",rel["configmap_name"],"-n",NS,"-o","json")
            if g4.object_uid(cm,expected)!=uid or cm.get("immutable") is not True or cm.get("data")!=raw or cm.get("binaryData") or g1.get(cm,"metadata","annotations","daneel.lab/policy-revision")!=rel["revision"]:
                return False,"Retained immutable release missing or changed"
        if self.variant:
            if self.object_uids["configmap"] in {x[2] for x in retained}: return False,"Expected separate IAM release ConfigMap"
            prior_pods=set(self.history[-1][1]["replica_uids"].values())
            if set(self.replica_uids.values()) & prior_pods: return False,"Expected new Pod identities after transition"
        elif self.object_uids["configmap"]!=oldids["configmap"]: return False,"Original ConfigMap UID changed"
        return True,"Persistent identities and retained prior ConfigMaps match; active revision verified"
    def inventory6(self):
        names=[("secret",TOKEN6,PROBE_NS)]
        for variant,(release,_) in self.releases.items():
            name=r6.probe_name(variant)
            names.extend([("configmap",release["configmap_name"],NS),("pod",name,PROBE_NS),("serviceaccount",name,PROBE_NS)])
        for kind,name,ns in names:
            if self.kt("get",kind,name,"-n",ns,"--ignore-not-found","-o","name"):
                return False,"Expected unused release/probe name already exists"
        return True,"All three release/probe names and temporary credential name are unused"
    def service_probe(self):
        name=r6.probe_name(self.variant)
        self.plan=r6.load_plan(self.plan_dir/self.variant/"plan.json",self.cfg,self.gate_cfg,self.c5,self.c6,self.release,self.accepted5["object_uids"]["deployment"])
        sa_exp,p_exp=r6.probe_objects6(self.cfg,self.p2,self.release,self.ca,self.plan["probe_run_id"])
        sa=self.kj("get","serviceaccount",name,"-n",PROBE_NS,"-o","json")
        self.object_uids["probe-serviceaccount"]=g4.object_uid(sa,sa_exp)
        if sa.get("automountServiceAccountToken") is not False: return False,"Probe credential automount enabled"
        p=self.kj("get","pod",name,"-n",PROBE_NS,"-o","json")
        self.probe_uid=g4.object_uid(p,p_exp)
        if not g4.safe_pod(p.get("spec",{}),p_exp["spec"]) or g1.get(p,"status","phase")!="Succeeded":
            return False,"Unexpected probe spec or state"
        s=g1.get(p,"status","containerStatuses",default=[])
        if len(s)!=1 or s[0].get("name")!="probe" or s[0].get("restartCount",0)!=0 or g1.get(s[0],"state","terminated","exitCode")!=0:
            return False,"Probe did not finish successfully"
        finished=dt.datetime.fromisoformat(g1.get(s[0],"state","terminated","finishedAt").replace("Z","+00:00"))
        age=(dt.datetime.now(dt.timezone.utc)-finished).total_seconds()
        if age < -60 or age>self.gate_cfg["maximum_probe_age_minutes"]*60: return False,"Probe expired"
        raw=self.kt("logs",name,"-n",PROBE_NS,"-c","probe","--limit-bytes=32768")
        if len(raw.encode())>=32000: raise g1.CheckError("Probe log truncated")
        records=[json.loads(line) for line in raw.splitlines()]
        ok,msg=expected_records(records,"service-"+self.variant,self.plan["probe_run_id"],self.release["revision"])
        if ok: self.events.extend(dict(x,target="service",pod_uid=self.probe_uid) for x in records)
        return ok,msg
    def replica_tests(self):
        mode="replica-"+self.variant if self.variant else "previous"
        for name,uid in sorted(self.replica_uids.items()):
            run=str(uuid.uuid4())
            with g4.tunnel(self,name):
                records=api.run(service_host(self.cfg),self.gate_cfg["local_https_port"],self.ca,self.token,self.release["revision"],mode,run,tunnel=True)
            if g1.get(self.kj("get","pod",name,"-n",NS,"-o","json"),"metadata","uid")!=uid:
                return False,"Replica changed while checking"
            ok,msg=expected_records(records,mode,run,self.release["revision"])
            if not ok: return False,msg
            self.events.extend(dict(x,target="replica",pod_uid=uid) for x in records)
        return True,f"{2*len(api.cases(mode))} per-replica fixed HTTPS cases at exact revision"
    def stable6(self):
        before=dict(self.object_uids); pods=dict(self.replica_uids); endpoints=list(self.endpoint_uids)
        ok,_=self.live_runtime()
        if not ok or before!=self.object_uids: return False,"Runtime identity changed during test"
        ok,_=self.ready_replicas()
        if not ok or pods!=self.replica_uids or endpoints!=self.endpoint_uids: return False,"Replica/endpoints changed during testing"
        ok,_=self.continuity6()
        if not ok: return False,"Retained source or persistent objects changed"
        if self.variant:
            name=r6.probe_name(self.variant)
            p=self.kj("get","pod",name,"-n",PROBE_NS,"-o","json")
            s=self.kj("get","serviceaccount",name,"-n",PROBE_NS,"-o","json")
            if g1.get(p,"metadata","uid")!=self.probe_uid or g1.get(s,"metadata","uid")!=before["probe-serviceaccount"]:
                return False,"Probe identity changed"
        return True,"Runtime and active/retained release stable"
    def run(self):
        checks=[
          ("G06-01","Accepted earlier release and sequence","TM-014 TM-015",self.prerequisite),
          ("G06-02","Required CLIs","TM-031",lambda:(all(shutil.which(x) for x in ("kubectl","gcloud",self.opa_cli)),"CLI availability")),
          ("G06-03","Strict IAM, Rego and mutation tests","TM-013 TM-015",self.local_policy),
          ("G06-04","Approved context","TM-031",self.context_matches),
          ("G06-05","Approved HTTPS API endpoint","TM-031",self.local_endpoint),
          ("G06-06","Approved GCP project","TM-031",self.gcp_project),
          ("G06-07","Approved GKE identity","TM-031",lambda:self.cloud_identity(self.gke())),
          ("G06-08","Kube-system UID","TM-031",self.kube_identity),
          ("G06-09","Kubernetes version","TM-026",self.version),
          ("G06-10","Namespace UIDs","TM-006 TM-031",self.namespaces),
          ("G06-11","No ordinary external exposure","TM-003 TM-012",self.exposure),
          ("G06-12","Exact live release/security","TM-014 TM-015",self.live_runtime),
          ("G06-13","Replicas and endpoint UIDs","TM-014",self.ready_replicas),
          ("G06-14","Persistent objects and retained releases","TM-014 TM-031",self.continuity6)]
        if self.phase=="preflight": checks.append(("G06-15","Unused release/probe names","TM-031",self.inventory6))
        if self.variant: checks.append(("G06-16","Fresh Service DNS HTTPS matrix","TM-003 TM-014",self.service_probe))
        checks.extend([("G06-17","Every replica tested","TM-010 TM-013 TM-014",self.replica_tests),
                       ("G06-18","Stable release and endpoints","TM-014 TM-031",self.stable6)])
        for ident,title,threats,fn in checks:
            if not self.check(ident,title,threats,fn): return
        self.add("G06-M01","Manual review","TM-013 TM-015 TM-031","REVIEW","Review approved scope, revocation and regrant, quiescence, access, cleanup, SpeechOPS.",False)
        self.add("G06-M02","Enforcement","TM-004 TM-005 TM-010","DEFERRED","PDP not yet on backend operation path; no enforcement claim.",False)

def report(v):
    run=f"gate06-{v.cfg['lab_id']}-{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"
    out=v.evidence/run; out.mkdir(parents=True,exist_ok=False)
    rs=[asdict(x) for x in v.results]; mandatory=[x for x in rs if x["mandatory"]]
    status="FAIL" if any(x["status"]=="FAIL" for x in mandatory) else "PASS" if required(v.phase).issubset({x["check_id"] for x in mandatory if x["status"]=="PASS"}) and all(x["status"]=="PASS" for x in mandatory) else "INCONCLUSIVE"
    rel=v.release or {}
    meta={"run_id":run,"gate":"06","phase":v.phase,"jira_epic":"KONG-7","lab_id":v.cfg["lab_id"],"timestamp":g1.utc(),
          "gate05_run_id":v.c6["gate05_run_id"],"previous_run_id":v.previous_run,
          "lab_config_sha256":config_hash(v.cfg),"gate04_config_sha256":config_hash(v.gate_cfg),
          "gate05_config_sha256":config_hash(v.c5),"gate06_config_sha256":config_hash(v.c6),
          "opa_image":v.gate_cfg["opa_image"],"opa_version":v.gate_cfg["opa_version"],
          "policy_revision":rel.get("revision"),"previous_revision":rel.get("previous_revision"),"iam_version":rel.get("iam_version"),
          "iam_sha256":rel.get("iam_sha256"),"object_uids":v.object_uids,"namespace_uids":v.namespace_uids,
          "replica_uids":v.replica_uids,"ready_endpoint_uids":v.endpoint_uids,"probe_run_id":v.plan["probe_run_id"] if v.plan else None,
          "probe_pod_uid":v.probe_uid,"api_cases":len(v.events),"manual_signoff_required":True,"validator_sha256":sha(Path(__file__).read_bytes())}
    (out/"run-metadata.json").write_text(json.dumps(meta,indent=2)+"\n")
    (out/"gate-results.json").write_text(json.dumps({"status":status,"checks":rs,"manual_signoff_required":True},indent=2)+"\n")
    (out/"gate-report.md").write_text(f"# Gate 06 validation\n\nRun: {run}\n\nPhase: {v.phase}\n\nAutomated status: **{status}**\n\nHuman signoff required. PDP evidence, not enforcement.\n\n| Check | Status | Detail |\n|---|---|---|\n"+"\n".join(f"|{x['check_id']}|{x['status']}|{x['detail']}|" for x in rs)+"\n")
    (out/"sanitized-events.jsonl").write_text("".join(json.dumps(x,separators=(",",":"))+"\n" for x in v.events))
    suite=ET.Element("testsuite",name="gate06",tests=str(len(rs)),failures=str(sum(x["status"]=="FAIL" for x in rs)),errors=str(sum(x["status"]=="INCONCLUSIVE" for x in rs)),skipped=str(sum(x["status"] in {"REVIEW","DEFERRED"} for x in rs)))
    for x in rs:
        elem=ET.SubElement(suite,"testcase",name=x["check_id"],classname="gate06")
        if x["status"]!="PASS": ET.SubElement(elem,{"FAIL":"failure","INCONCLUSIVE":"error","REVIEW":"skipped","DEFERRED":"skipped"}[x["status"]],message=x["detail"])
    ET.ElementTree(suite).write(out/"junit.xml",encoding="utf-8",xml_declaration=True)
    (out/"sha256-manifest.txt").write_text("".join(f"{sha((out/n).read_bytes())}  {n}\n" for n in sorted(FILES6)))
    print(f"Automated {v.phase}: {status}; human acceptance required. Evidence: {out}")
    return {"PASS":0,"FAIL":1,"INCONCLUSIVE":2}[status]

def main():
    p=argparse.ArgumentParser(description=__doc__); args6(p)
    p.add_argument("--phase",choices=("preflight","baseline","revoked","final","rollback"),required=True)
    p.add_argument("--previous-run",help="Passing prior Gate 06 run ID for baseline, revoked or final")
    p.add_argument("--manifests",type=Path,default=ROOT/"build/gate06/manifests")
    a=p.parse_args()
    try: v=Gate06(a,*configs6(a))
    except (OSError,ValueError,TypeError,g1.ConfigError): print("Invalid reviewed config",file=sys.stderr); return 2
    try: v.run()
    except (OSError,ValueError,TypeError,KeyError,AttributeError,g1.CheckError): v.add("G06-ERR","Validation error","TM-031","INCONCLUSIVE","Validation stopped safely; diagnose without exposing secrets.")
    try: return report(v)
    except OSError: print("Evidence write failed",file=sys.stderr); return 2
if __name__=="__main__": sys.exit(main())
