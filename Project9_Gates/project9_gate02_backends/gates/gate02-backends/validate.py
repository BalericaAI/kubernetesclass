#!/usr/bin/env python3
"""Gate 02 validation: no cluster writes, no exec, no Secret reads.

Preflight is read-only. Verify and final inspect a separately deployed,
bounded in-cluster synthetic probe and independently read backend logs.
An instructor must approve deployment, recovery and SpeechOPS.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import shutil
import sys
import uuid
import xml.etree.ElementTree as ET
from dataclasses import asdict
from pathlib import Path

from common import (ROOT, g1, probe, PROBE_POD, G2_FILES, PROJECT_LABEL, LAB_LABEL,
                    PROJECT, labels, probe_labels, matches, load_configs,
                    gate01_metadata, verify_run, load_plan, config_hash)


def owned(obj, expected):
    return matches(g1.get(obj,"metadata","labels",default={}), expected) and not g1.get(obj,"metadata","deletionTimestamp")


def env_vars(container):
    entries = container.get("env", [])
    if not isinstance(entries,list) or len({e.get("name") for e in entries}) != len(entries):
        raise g1.CheckError("Unexpected or duplicate container environment")
    return {entry["name"]: {k:v for k,v in entry.items() if k!="name"} for entry in entries}


def safe_spec(spec, container):
    sec = spec.get("securityContext", {})
    cs = container.get("securityContext", {})
    res = container.get("resources", {})
    # Exact sample shape: no elevated privileges, token, volume or host namespace.
    return (spec.get("automountServiceAccountToken") is False
            and all(spec.get(k, False) is False for k in ("hostNetwork","hostPID","hostIPC"))
            and not any(spec.get(k) for k in ("initContainers","ephemeralContainers","volumes"))
            and not container.get("volumeMounts") and not container.get("envFrom")
            and sec.get("runAsNonRoot") is True and sec.get("runAsUser")==65532
            and sec.get("runAsGroup")==65532 and g1.get(sec,"seccompProfile","type")=="RuntimeDefault"
            and cs.get("runAsNonRoot",True) is True and cs.get("privileged",False) is False
            and cs.get("runAsUser",65532)==65532 and cs.get("runAsGroup",65532)==65532
            and g1.get(cs,"seccompProfile","type",default="RuntimeDefault")=="RuntimeDefault"
            and cs.get("allowPrivilegeEscalation") is False and cs.get("readOnlyRootFilesystem") is True
            and "ALL" in g1.get(cs,"capabilities","drop",default=[])
            and not g1.get(cs,"capabilities","add",default=[])
            and all(g1.get(res,k,r) for k in ("requests","limits") for r in ("cpu","memory")))


def backend_spec(spec, resource, image):
    containers = spec.get("containers", [])
    if len(containers)!=1:
        return False
    c = containers[0]
    expected_env = {"KINGDOM":{"value":resource}, "PORT":{"value":str(probe.PORTS[resource])},
                    "POD_UID":{"valueFrom":{"fieldRef":{"apiVersion":"v1","fieldPath":"metadata.uid"}}}}
    actual = env_vars(c)
    # Kubernetes may default fieldRef.apiVersion to v1.
    f = g1.get(actual,"POD_UID","valueFrom","fieldRef")
    if isinstance(f,dict) and "apiVersion" not in f:
        f["apiVersion"]="v1"
    return (safe_spec(spec,c) and spec.get("serviceAccountName")==resource+"-sa"
            and c.get("name")=="kingdoms" and c.get("image")==image
            and not c.get("command") and not c.get("args")
            and actual==expected_env
            and any(p.get("name")=="http" and p.get("containerPort")==probe.PORTS[resource]
                    and p.get("protocol","TCP")=="TCP" for p in c.get("ports",[]))
            and all(g1.get(c,k,"httpGet","path")==p and g1.get(c,k,"httpGet","port")=="http"
                    for k,p in (("startupProbe","/healthz"),("livenessProbe","/healthz"),("readinessProbe","/readyz"))))


def parse_probe_records(raw, run_id):
    expected = {(r,c[0]):c for r in probe.PORTS for c in probe.CASES}
    records = {}
    receipts = []
    traces = set()
    for line in raw.splitlines():
        try:
            obj = json.loads(line)
            if not isinstance(obj,dict) or set(obj)!={"run_id","resource","case_id","trace_id","status","receipt","health"}:
                raise ValueError
            key=(obj["resource"],obj["case_id"])
            if key not in expected or key in records or obj["run_id"]!=run_id:
                raise ValueError
            _,_,_,status,operation=expected[key]
            if type(obj["status"]) is not int or obj["status"]!=status:
                raise ValueError
            if key[1]=="invalid-trace":
                if obj["trace_id"] is not None: raise ValueError
            else:
                if not probe.canonical_uuid(obj["trace_id"]) or obj["trace_id"] in traces: raise ValueError
                traces.add(obj["trace_id"])
            if operation:
                if obj["health"] is not None or not probe.valid_receipt(obj["receipt"], key[0], operation, obj["trace_id"]):
                    raise ValueError
                receipts.append(obj["receipt"])
            elif key[1] in ("health","ready"):
                if obj["receipt"] is not None or obj["health"]!={"resource":key[0],"status":"ok" if key[1]=="health" else "ready"}:
                    raise ValueError
            elif obj["receipt"] is not None or obj["health"] is not None:
                raise ValueError
            records[key]=obj
        except (ValueError,TypeError,KeyError,AttributeError) as exc:
            raise g1.CheckError("Probe record invalid, duplicate, or unexpected result") from exc
    if set(records)!=set(expected) or len({r["event_id"] for r in receipts})!=len(receipts):
        raise g1.CheckError("Probe evidence incomplete or duplicate receipt IDs")
    return records,receipts


def correlate(records, receipts, backend_logs, backend_uids):
    # Compare one receipt from probe response to exactly one independent stdout
    # record in the current corresponding Pod. Never treat log absence alone
    # as proof of global nonexecution.
    logs=[]
    for resource,raw in backend_logs.items():
        for line in raw.splitlines():
            if not line.startswith("{"):
                continue  # uvicorn lifecycle, not a request/access log
            try:
                event=json.loads(line)
            except ValueError as exc:
                raise g1.CheckError("Malformed backend JSON event") from exc
            if not isinstance(event,dict) or not probe.valid_receipt(event,resource,event.get("operation"),event.get("trace_id")) or event.get("operation") not in {"read","status","write","restart","delete"} or event.get("backend_instance")!=backend_uids[resource]:
                raise g1.CheckError("Unexpected backend event or instance")
            logs.append(event)
    for r in receipts:
        if r["backend_instance"]!=backend_uids[r["resource"]]:
            return False,"Probe response references unexpected or replaced Pod UID"
        matches_=[e for e in logs if e["trace_id"]==r["trace_id"]]
        if len(matches_)!=1 or matches_[0]!=r:
            raise g1.CheckError("Missing, duplicate or mismatched independent receipt")
    negative={rec["trace_id"] for key,rec in records.items() if rec["status"]>=400 and rec["trace_id"]}
    if any(e["trace_id"] in negative for e in logs):
        return False,"A rejected request has a matching backend execution event"
    return True,"Ten receipts matched exactly; no matching receipt for eight valid-trace rejected cases in observed logs"


class Gate02(g1.Validator):
    def __init__(self,lab,cfg,phase,evidence,plan_path,baseline):
        super().__init__(lab,phase)
        self.gate_cfg=cfg
        self.evidence=evidence
        self.plan_path=plan_path
        self.baseline=baseline
        self.prereq=None
        self.plan=None
        self.backends={}
        self.deployment_uids={}
        self.receipts=[]
        self.probe_uid=None
        self.case_count=0

    def prerequisite(self):
        self.prereq=gate01_metadata(self.evidence,self.cfg,self.gate_cfg)
        return True,"Accepted Gate 01 final automated evidence matches local config; human approval separately required"

    def namespace_identity(self,name):
        ok,_=self.namespace(name)
        expected=self.prereq["namespace_uids"][name]
        match=ok and self.namespace_uids.get(name)==expected
        return match,"Namespace labels, Active state and original UID match" if match else "Namespace missing or ownership/UID changed; stop"

    def inventory(self,resource):
        for kind,name in (("serviceaccount",resource+"-sa"),("deployment",resource),("service",resource+"-service")):
            raw=self.kt("get",kind,name,"-n",resource,"--ignore-not-found","-o","json")
            if raw:
                obj=json.loads(raw)
                if not owned(obj,labels(resource,self.cfg)):
                    return False,"Existing object conflicts with approved ownership labels; do not adopt"
        return True,"Names absent or matching project labels; independent ownership review required"

    def live_backend(self,resource):
        lab=self.cfg
        expected=labels(resource,lab)
        image=self.gate_cfg["kingdoms_image"]
        sa=self.kj("get","serviceaccount",resource+"-sa","-n",resource,"-o","json")
        d=self.kj("get","deployment",resource,"-n",resource,"-o","json")
        svc=self.kj("get","service",resource+"-service","-n",resource,"-o","json")
        if not all(owned(x,expected) for x in (sa,d,svc)):
            return False,"ServiceAccount/Deployment/Service labels or lifecycle mismatch"
        if sa.get("automountServiceAccountToken") is not False:
            return False,"ServiceAccount token automount not disabled"
        if (g1.get(d,"spec","replicas")!=1 or
            g1.get(d,"spec","selector","matchLabels")!=expected or
            g1.get(d,"spec","selector","matchExpressions",default=[]) or
            not matches(g1.get(d,"spec","template","metadata","labels"),expected) or
            not backend_spec(g1.get(d,"spec","template","spec",default={}),resource,image)
            or g1.get(d,"status","observedGeneration",default=-1)<g1.get(d,"metadata","generation",default=0)
            or any(g1.get(d,"status",key,default=0)!=1 for key in ("availableReplicas","readyReplicas","updatedReplicas"))):
            return False,"Deployment contract, replica readiness, identity, image or hardening mismatch"
        spec=svc.get("spec",{})
        ports=spec.get("ports",[])
        if (spec.get("type")!="ClusterIP" or spec.get("clusterIP") in (None,"None","")
                or spec.get("externalIPs") or spec.get("loadBalancerIP")
                or spec.get("selector")!=expected or len(ports)!=1
                or ports[0].get("port")!=probe.PORTS[resource] or ports[0].get("targetPort")!="http"
                or ports[0].get("protocol","TCP")!="TCP" or ports[0].get("nodePort")):
            return False,"Service is not the approved internal port/selector contract"
        selector=",".join(f"{k}={v}" for k,v in expected.items())
        items=self.kj("get","pods","-n",resource,"-l",selector,"-o","json").get("items")
        if not isinstance(items,list):
            raise g1.CheckError("Pod inventory unavailable")
        live=[p for p in items if not g1.get(p,"metadata","deletionTimestamp")]
        if len(live)!=1:
            return False,"Expected exactly one current backend Pod after rollout"
        p=live[0]
        if (not owned(p,expected) or not backend_spec(p.get("spec",{}),resource,image)
                or g1.get(p,"status","phase")!="Running"
                or not any(c.get("type")=="Ready" and c.get("status")=="True" for c in g1.get(p,"status","conditions",default=[]))):
            return False,"Current Pod not Ready or differs from hardened contract"
        uid=g1.get(p,"metadata","uid")
        duid=g1.get(d,"metadata","uid")
        pname=g1.get(p,"metadata","name")
        refs=g1.get(p,"metadata","ownerReferences",default=[])
        owners=[r for r in refs if r.get("controller") is True and r.get("kind")=="ReplicaSet"]
        if len(owners)!=1 or not probe.canonical_uuid(uid) or not probe.canonical_uuid(duid) or not g1.NAME_PATTERN.fullmatch(pname or ""):
            return False,"Pod identity/controller reference unavailable"
        rs=self.kj("get","replicaset",owners[0]["name"],"-n",resource,"-o","json")
        if g1.get(rs,"metadata","uid")!=owners[0]["uid"] or not any(
            r.get("kind")=="Deployment" and r.get("controller") is True and r.get("uid")==duid
            for r in g1.get(rs,"metadata","ownerReferences",default=[])):
            return False,"Pod is not owned by the expected Deployment"
        slices=self.kj("get","endpointslices.discovery.k8s.io","-n",resource,"-l",
                       f"kubernetes.io/service-name={resource}-service","-o","json")
        endpoints=[e for s in slices.get("items",[]) for e in s.get("endpoints",[])
                   if g1.get(e,"conditions","ready") is True and g1.get(e,"conditions","terminating") is not True]
        if not endpoints or any(g1.get(e,"targetRef","uid")!=uid or not e.get("addresses") for e in endpoints):
            return False,"Ready Service endpoint does not target the expected live Pod"
        # Store only identifiers, never raw object specs or container environment.
        self.backends[resource]={"uid":uid,"name":pname}
        self.deployment_uids[resource]=duid
        return True,"Owned SA, hardened Deployment and live Ready Pod, internal Service and ready endpoint match"

    def probe_run(self):
        self.plan=load_plan(self.plan_path,self.cfg,self.gate_cfg)
        p=self.kj("get","pod",PROBE_POD,"-n","security-testing","-o","json")
        self.probe_uid=g1.get(p,"metadata","uid")
        spec=p.get("spec",{})
        containers=spec.get("containers",[])
        statuses=g1.get(p,"status","containerStatuses",default=[])
        if not owned(p,probe_labels(self.cfg)) or not probe.canonical_uuid(self.probe_uid) or len(containers)!=1 or len(statuses)!=1:
            return False,"Probe identity or container count mismatch"
        c=containers[0]
        domain=self.cfg["dns_target"].rstrip(".").removeprefix("kubernetes.default.svc.")
        script=(ROOT/"tests/integration/gate02_probe.py").read_text()
        if (not safe_spec(spec,c) or spec.get("restartPolicy")!="Never" or spec.get("activeDeadlineSeconds")!=150
                or c.get("image")!=self.gate_cfg["kingdoms_image"] or c.get("name")!="probe"
                or c.get("command")!=["python","-c",script] or c.get("args")
                or env_vars(c)!={"PROBE_RUN_ID":{"value":self.plan["probe_run_id"]},"CLUSTER_DOMAIN":{"value":domain}}
                or g1.get(p,"status","phase")!="Succeeded" or g1.get(statuses[0],"state","terminated","exitCode")!=0
                or statuses[0].get("restartCount",0)!=0):
            return False,"Probe is not the exact approved successful synthetic run"
        finished=dt.datetime.fromisoformat(g1.get(statuses[0],"state","terminated","finishedAt").replace("Z","+00:00"))
        age=(dt.datetime.now(dt.timezone.utc)-finished).total_seconds()
        if age < -60 or age>self.gate_cfg["maximum_probe_age_minutes"]*60:
            return False,"Probe result stale; create a new approved run"
        raw=self.kt("logs",PROBE_POD,"-n","security-testing","-c","probe","--limit-bytes=131072")
        if len(raw.encode())>=130000:
            raise g1.CheckError("Probe output may be truncated")
        records,receipts=parse_probe_records(raw,self.plan["probe_run_id"])
        self.case_count=len(records)
        self.records=records
        self.candidate_receipts=receipts
        return True,f"{self.case_count} independent HTTP/receipt cases match expected contract (12 per kingdom)"

    def receipt_proof(self):
        if set(self.backends)!=set(probe.PORTS) or not hasattr(self,"records"):
            raise g1.CheckError("Required backend or probe evidence unavailable")
        logs={}
        for resource,b in self.backends.items():
            raw=self.kt("logs",b["name"],"-n",resource,"-c","kingdoms","--limit-bytes=131072")
            if len(raw.encode())>=130000:
                raise g1.CheckError("Backend log window may be truncated")
            # Re-read Pod UID after log collection to exclude replacement races.
            if g1.get(self.kj("get","pod",b["name"],"-n",resource,"-o","json"),"metadata","uid")!=b["uid"]:
                raise g1.CheckError("Backend Pod replaced while collecting logs")
            logs[resource]=raw
        ok,detail=correlate(self.records,self.candidate_receipts,logs,{r:b["uid"] for r,b in self.backends.items()})
        if ok:
            self.receipts=self.candidate_receipts
        return ok,detail

    def recovery(self):
        if not self.baseline:
            raise g1.CheckError("Final phase requires passing pre-recovery verify run")
        needed={f"G02-{n:02}" for n in range(1,9)} | {"G02-09.1","G02-09.2","G02-09.3","G02-11.1","G02-11.2","G02-12","G02-13"}
        meta=verify_run(self.evidence,self.baseline,G2_FILES,needed)
        if (meta.get("gate")!="02" or meta.get("phase")!="verify" or meta.get("lab_id")!=self.cfg["lab_id"]
            or meta.get("gate01_run_id")!=self.gate_cfg["gate01_run_id"]
            or meta.get("lab_config_sha256")!=config_hash(self.cfg) or meta.get("gate02_config_sha256")!=config_hash(self.gate_cfg)
            or meta.get("deployment_uids")!=self.deployment_uids):
            raise g1.CheckError("Baseline does not match this deployment, lab and config")
        old=meta.get("backend_pod_uids",{})
        now={r:b["uid"] for r,b in self.backends.items()}
        if not all(probe.canonical_uuid(old.get(r)) for r in probe.PORTS) or not all(now.get(r) for r in probe.PORTS) or not self.plan:
            raise g1.CheckError("Replacement comparison unavailable")
        ok=(old["falcon"]!=now["falcon"] and old["lindworm"]==now["lindworm"]
            and meta.get("probe_run_id")!=self.plan["probe_run_id"] and meta.get("probe_pod_uid")!=self.probe_uid)
        return ok,"Falcon replaced under same Deployment; Lindworm unchanged; new probe run" if ok else "Required isolated Falcon replacement/new probe not demonstrated"

    def run(self):
        if not self.check("G02-01","Gate 01 evidence","TM-031",self.prerequisite): return
        guards=[
            ("G02-02","Required CLIs",lambda:(all(shutil.which(x) for x in ("kubectl","gcloud")),"CLI availability")),
            ("G02-03","Approved context",self.context_matches),
            ("G02-04","Approved TLS endpoint",self.local_endpoint),
            ("G02-05","Approved GCP project",self.gcp_project),
        ]
        for ident,label,fn in guards:
            if not self.check(ident,label,"TM-031",fn): return
        try:
            cluster=self.gke()
        except g1.CheckError as exc:
            self.add("G02-06","GKE identity","TM-031","INCONCLUSIVE",str(exc)); return
        if not self.check("G02-06","GKE identity","TM-031",lambda:self.cloud_identity(cluster)):return
        if not self.check("G02-07","Cluster UID","TM-031",self.kube_identity):return
        if not self.check("G02-08","Reviewed Kubernetes versions","TM-026",self.version):return
        for i,name in enumerate(("falcon","lindworm","security-testing"),1):
            if not self.check(f"G02-09.{i}",f"Gate 01 namespace identity {name}","TM-031 TM-006",lambda n=name:self.namespace_identity(n)):return
        if self.phase=="preflight":
            for i,r in enumerate(probe.PORTS,1):
                self.check(f"G02-10.{i}",f"Owned resource inventory {r}","TM-031",lambda r=r:self.inventory(r))
            self.add("G02-M01","Human change approval","TM-031 TM-026","REVIEW",
                     "Review image provenance/scan, deployment permissions, isolation and ownership before any writes.",False)
            return
        for i,r in enumerate(probe.PORTS,1):
            self.check(f"G02-11.{i}",f"Live hardened backend {r}","TM-018 TM-025 TM-026",lambda r=r:self.live_backend(r))
        self.check("G02-12","Independent in-cluster probe","TM-018 TM-021",self.probe_run)
        self.check("G02-13","Independent receipt correlation","TM-016 TM-021 TM-032",self.receipt_proof)
        if self.phase=="final":
            self.check("G02-14","Controlled replacement evidence","TM-018 TM-031",self.recovery)
        else:
            self.add("G02-14","Controlled replacement","TM-018","DEFERRED","Required in final phase after instructor-approved recovery.",False)
        self.add("G02-M01","Human acceptance","TM-031 TM-026","REVIEW",
                 "Instructor must review ingress isolation, image build/scan, scope, recovery activity, cleanup and SpeechOPS.",False)
        self.add("G02-M02","Runtime authorization and network isolation","TM-004 TM-005 TM-007","DEFERRED",
                 "Direct internal simulation only; Kong/OPA/PEP/network controls delivered in later Gates.",False)


def write_report(v,out_root):
    run=f"gate02-{v.cfg['lab_id']}-{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"
    out=out_root/run
    out.mkdir(parents=True,exist_ok=False)
    results=[asdict(r) for r in v.results]
    mandatory=[r for r in results if r["mandatory"]]
    status="FAIL" if any(r["status"]=="FAIL" for r in mandatory) else "INCONCLUSIVE" if not mandatory or any(r["status"]!="PASS" for r in mandatory) else "PASS"
    meta={"run_id":run,"gate":"02","jira_epic":"KONG-3","phase":v.phase,"lab_id":v.cfg["lab_id"],
          "timestamp":g1.utc(),"gate01_run_id":v.gate_cfg["gate01_run_id"],
          "lab_config_sha256":config_hash(v.cfg),"gate02_config_sha256":config_hash(v.gate_cfg),
          "image":v.gate_cfg["kingdoms_image"],"namespace_uids":v.namespace_uids,
          "backend_pod_uids":{r:b["uid"] for r,b in v.backends.items()},"deployment_uids":v.deployment_uids,
          "probe_run_id":v.plan["probe_run_id"] if v.plan else None,"probe_pod_uid":v.probe_uid,
          "probe_cases":v.case_count,"matched_receipts":len(v.receipts),"baseline_run":v.baseline,
          "validator_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
          "manual_signoff_required":True,"policy_revision":None}
    (out/"run-metadata.json").write_text(json.dumps(meta,indent=2)+"\n")
    (out/"gate-results.json").write_text(json.dumps({"status":status,"checks":results,"manual_signoff_required":True},indent=2)+"\n")
    lines=["# Gate 02 validation","",f"Run: {run}",f"Phase: {v.phase}",f"Automated status: **{status}**",
           "Instructor approval required; direct simulations are not runtime authorization proof.","","| Check | Status | Detail |","|---|---|---|"]
    for r in results:
        detail=r["detail"].replace("|","\\|").replace("\n"," ")
        lines.append(f"| {r['check_id']} | {r['status']} | {detail} |")
    (out/"gate-report.md").write_text("\n".join(lines)+"\n")
    (out/"sanitized-events.jsonl").write_text("".join(json.dumps(r,separators=(",",":"))+"\n" for r in v.receipts))
    suite=ET.Element("testsuite",name="gate02",tests=str(len(results)),failures=str(sum(r["status"]=="FAIL" for r in results)),
                     errors=str(sum(r["status"]=="INCONCLUSIVE" for r in results)),skipped=str(sum(r["status"] in {"REVIEW","DEFERRED"} for r in results)))
    for r in results:
        case=ET.SubElement(suite,"testcase",name=r["check_id"],classname="gate02")
        tags={"FAIL":"failure","INCONCLUSIVE":"error","DEFERRED":"skipped","REVIEW":"skipped"}
        if r["status"] in tags: ET.SubElement(case,tags[r["status"]],message=r["detail"])
    ET.ElementTree(suite).write(out/"junit.xml",encoding="utf-8",xml_declaration=True)
    (out/"sha256-manifest.txt").write_text("".join(f"{hashlib.sha256((out/name).read_bytes()).hexdigest()}  {name}\n" for name in sorted(G2_FILES)))
    print(f"\nAutomated {v.phase}: {status}; human review required.\nEvidence: {out}")
    return {"PASS":0,"FAIL":1,"INCONCLUSIVE":2}[status]


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--phase",choices=("preflight","verify","final"),required=True)
    p.add_argument("--lab-config",type=Path,default=ROOT/"requirements/lab-config.local.yaml")
    p.add_argument("--config",type=Path,default=ROOT/"build/gate02-config.local.yaml")
    p.add_argument("--plan",type=Path,default=ROOT/"build/gate02/plan.json")
    p.add_argument("--baseline-run",help="Passing Gate 02 verify run ID; required in final phase")
    p.add_argument("--evidence-dir",type=Path,default=ROOT/"evidence")
    a=p.parse_args(argv)
    try:
        lab,cfg=load_configs(a.lab_config,a.config)
    except (OSError,ValueError,TypeError,g1.ConfigError):
        print("INCONCLUSIVE: invalid or missing reviewed configuration",file=sys.stderr);return 2
    v=Gate02(lab,cfg,a.phase,a.evidence_dir,a.plan,a.baseline_run)
    v.run()
    try: return write_report(v,a.evidence_dir)
    except OSError:
        print("INCONCLUSIVE: evidence could not be persisted",file=sys.stderr);return 2


if __name__=="__main__":
    sys.exit(main())
