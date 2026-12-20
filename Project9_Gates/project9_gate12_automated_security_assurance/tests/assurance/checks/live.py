"""Live Gate 12 checks reuse earlier contracts, not earlier PASS as fresh proof.
No cluster object creation/deletion/patching is performed by this module.
"""
from pathlib import Path
import copy,json,ssl,time,subprocess,shutil
from collections import Counter
from types import SimpleNamespace
from checks.contracts import c,v11,config12,source_fingerprint,historic_snapshot,preserved,expected_edge,verify_trace,status_counts
from checks.local import opa_pin
from reporting import digest,sha,read_bounded,verify_run

class Live:
    def __init__(self,a,configs,review):
        self.a=a;self.configs=configs;self.lab=configs[0];self.review=review;self.phase=a.phase
        self.edge_rows=[];self.net_rows=[];self.matches=0;self.snapshot_raw=None;self.payload=None;self.events=[]
        self.base=None;self.reference=None;self.prior=[];self.probe_ids={};self.unit_summary=None
        self.plan=None;self.revision=None;self.recovery_count=0;self.outage_count=0
    def accepted(self):
        run=self.review["gate11_run_id"];path=self.a.evidence_dir/run
        if sha(read_bounded(path/"sha256-manifest.txt",8192))!=self.review["gate11_manifest_sha256"]:
            raise ValueError("Gate 11 digest mismatch")
        m=c.verify_run(self.a.evidence_dir,run,c.FILES11,v11.required("final"))
        if (m["gate"],m["phase"],m["lab_id"],m["replay_count"],m["matched_backend_receipts"])!=("11","final",self.lab["lab_id"],5,2):
            raise ValueError("Gate 11 final evidence mismatch")
        a=copy.copy(self.a);a.phase="final";a.previous_run=m["previous_run"]
        self.base=v11.Gate11(a,self.configs);self.base.prior()
        if m["plan"]!=self.base.plan:raise ValueError("Gate 11 plan differs")
        self.revision=self.base.config.approved_revision
        old,old_events=historic_snapshot(read_bounded(path/"observer-snapshot.json").decode(),self.base.config,m)
        gate11_rows=[json.loads(x) for x in read_bounded(path/"sanitized-events.jsonl").splitlines()]
        if len(gate11_rows)!=5 or sum(r["status"]==200 for r in gate11_rows)!=2 or sum(r["status"]==403 for r in gate11_rows)!=3 or not v11.verify_replay(old,old_events,gate11_rows):
            raise ValueError("Gate 11 replay evidence mismatch")
        self.plan={"source_sha256":source_fingerprint(),"lab_config_sha256":c.config_hash(self.lab),
                   "gate12_config_sha256":digest(self.review),"gate11_plan":self.base.plan,
                   "gate11_run_id":run,"gate11_manifest_sha256":self.review["gate11_manifest_sha256"],"revision":self.revision}
        self.reference=(m,old)
        if self.phase!="preflight":
            ref=self.a.previous_run;h=self.a.previous_manifest_sha256
            for p in (("preflight",) if self.phase=="isolation" else ("isolation","preflight")):
                pm,r,b=verify_run(self.a.evidence_dir,ref,h,p)
                if pm["lab_id"]!=self.lab["lab_id"] or pm["plan"]!=self.plan:raise ValueError("Prior Gate 12 plan differs")
                pp,events=historic_snapshot(read_bounded(b/"observer-snapshot.json").decode(),self.base.config,pm)
                rows=[json.loads(x) for x in read_bounded(b/"sanitized-events.jsonl").splitlines()]
                edge=[x["record"] for x in rows if x["kind"]=="edge"]
                matrix=c.v9.edge.cases(False)
                if p=="isolation":matrix=matrix[:40]
                if not expected_edge(matrix,edge) or not verify_trace(pp,events,edge) or pm["matched_backend_receipts"]!=18 or pm["edge_case_count"]!=len(matrix) or pm["network_case_count"]!=(20 if p=="isolation" else 0):
                    raise ValueError("Prior phase regression evidence mismatch")
                if p=="isolation":
                    network=[x["record"] for x in rows if x["kind"]=="network"]
                    if not self.network_records(network,self.base.m10["targets"]):raise ValueError("Prior isolation evidence mismatch")
                self.prior.append((pm,pp));ref=pm["previous_run"];h=pm["previous_manifest_sha256"]
            if ref is not None or h is not None:raise ValueError("Unexpected predecessor")
            pm,pp=self.prior[0];self.reference=(pm,pp)
            # Prove the historical chain retains every prior record.
            lineage=[old]+[p for _,p in reversed(self.prior)]
            if not all(preserved(a,b) for a,b in zip(lineage,lineage[1:])) or any(any(pm[k]!=m[k] for k in ("ids","pvc_uid","pod_uid","store_id")) for pm,_ in self.prior):
                raise ValueError("Prior evidence lost records")
        # Gate 11's final checker expects its immediately previous observer to be replaced.
        # Gate 12 independently verifies exactly the replacement prescribed by its phase.
        self.base.phase="live"
        self.base.v.history=[]  # Gate 10 accepted chain verified above; new temporary probe UIDs.
        return True,"Accepted Gate 01–11 chain, frozen source/config/plan, verified prerequisite snapshots"
    def scope(self):
        if not all(shutil.which(x) for x in ("kubectl","gcloud",self.a.opa_cli)):return "INCONCLUSIVE","Required CLIs unavailable",0,0
        return self.base.foundation()
    def policy(self):
        status,msg=opa_pin(self.a.opa_cli,self.configs[3]["opa_version"])
        if status!="PASS":return status,msg,1,0
        c.v8.r8.policy_suite(self.a,self.configs[3],self.base.v.v.new)
        return "PASS","Exact OPA version, current reviewed release strict compile and Rego regressions",1,1
    def protected(self):
        v=self.base.v
        for fn in (v.runtime,v.gateway_selector,v.discover,v.policy_inventory,v.dns):
            ok,msg=fn()
            if not ok:return ok,msg
        m=self.base.m10
        if (v.targets,v.netuids,v.kong_info,v.dns_info)!=(m["targets"],m["netpol_uids"],m["kong"],m["dns"]):
            return False,"Resource UID, IP, selector, DNS or policy inventory drift"
        if self.phase=="isolation":
            ok,msg=v.probes_check()
            if not ok:return ok,msg
            current={role:copy.deepcopy(v.sources[role]) for role in c.PROBES}
            if self.probe_ids and current!=self.probe_ids:return False,"Probe identities changed"
            self.probe_ids=current
            testing={self.probe_ids["chopper"]["uid"]}
        else:
            for ns,name in c.PROBES.values():
                for kind in ("pod","sa"):
                    if self.base.kt("get",kind,name,"-n",ns,"--ignore-not-found","-o","name"):return False,"Temporary probe still present"
            for ns in c.PROTECTED:
                want={p["uid"] for t in v.targets.values() for p in t["pods"] if p["namespace"]==ns}
                if {p["metadata"]["uid"] for p in self.base.kj("get","pods","-n",ns,"-o","json")["items"]}!=want:return False,"Unexpected protected Pod"
            testing=set()
        if {p["metadata"]["uid"] for p in self.base.kj("get","pods","-n","security-testing","-o","json")["items"]}!=testing:
            return False,"Unexpected workload in dedicated security-testing namespace"
        return True,"Exact approved policies, routes, identity bindings, TLS, revision and scope"
    def observer(self):
        for fn in (self.base.no_service,self.base.namespace_inventory,self.base.live_objects,self.base.rbac):
            ok,msg=fn()
            if not ok:return ok,msg
        m,old=self.reference
        if self.base.ids!=m["ids"] or self.base.pvc_uid!=m["pvc_uid"]:return False,"Observer resource or PVC UID drift"
        same=self.base.pod_uid==m["pod_uid"]
        if same!=(self.phase!="final"):return False,"Observer Pod identity not appropriate to exercise phase"
        p,events=self.base.read_snapshot()
        if not preserved(old,p):return False,"Observed evidence was lost or changed"
        self.payload,self.events,self.snapshot_raw=p,events,self.base.snapshot_raw
        return True,"Fresh healthy observer, exact scoped RBAC, same store and retained records"
    def edge(self):
        v=self.base.v.v
        cases=c.v9.edge.cases(False)
        if self.phase=="isolation":cases=cases[:40]
        keys={u:c.cred3.read_key(self.a.credentials/(c.g3c.credential_name(u,True)+".json")) for u in ("darth-malgus","hk-47")}
        keys.update(chewbacca=c.cred3.read_key(self.a.new_credentials/(c.NEWKEY+".json")),chopper=c.cred3.read_key(self.a.new_credentials/(c.CHOPPER+".json")))
        if len(set(keys.values()))!=4:return "FAIL","Active identities are not unique",len(cases),0
        ctx=ssl.create_default_context(cafile=str(c.g3c.ca_path(v.p3)));ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        before=v.snapshot()
        with c.g3v.port_forward(v.gw):
            for case in cases:
                try:
                    self.edge_rows.append(c.v9.edge.execute(v.p3["hostname"],v.p3["local_https_port"],ctx,case,keys,None))
                except ValueError:
                    return "FAIL","Unexpected HTTP or response/trace contract at case "+case[0],len(cases),len(self.edge_rows)
        after=v.snapshot()
        self.matches=c.v9.correlate(self.edge_rows,c.v9.delta(before["pep"],after["pep"]),[e for r in v.backends for e in c.v9.delta(before[r],after[r])],v.backends,v.revision)
        ok=self.matches==18 and expected_edge(cases,self.edge_rows)
        return "PASS" if ok else "FAIL",f"{len(self.edge_rows)} HTTP cases; {self.matches} independent receipts; status counts {status_counts(self.edge_rows)}",len(cases),len(self.edge_rows)
    def direct(self):
        ok,msg=self.base.v.v.direct_negative()
        return "PASS" if ok else "FAIL",msg,2,2 if ok else 0
    def admin(self):
        ok,msg=self.base.v.dns_and_admin()
        return "PASS" if ok else "FAIL",msg,9,9 if ok else 0
    @staticmethod
    def network_records(rows,targets):
        expected=c.cases10()
        if len(rows)!=len(expected):return False
        for r,(name,src,dst,mode,allow) in zip(rows,expected):
            if (r["case_id"],r["source"],r["target"],r["target_mode"],r["expected"],r["observed"])!=(name,src,dst,mode,"allow" if allow else "block","connected" if allow else "timeout"):
                return False
            if name=="A01":
                if r["attempts"]!=[]:return False
            elif not c.v10.judge(r["attempts"],c.v10.expected_addresses(targets[dst],mode),allow):return False
        return True
    def network(self):
        v=self.base.v
        # A01 is already independently proven by the 40 actual HTTP cases.
        self.net_rows=[{"case_id":"A01","source":"kong","target":"pep","target_mode":"edge","expected":"allow","observed":"connected","attempts":[]}]
        before=v.v.snapshot()
        for i,src,dst,mode,allow in c.cases10()[1:]:
            addrs=c.v10.expected_addresses(v.targets[dst],mode)
            rows=v.exec_python(src,c.v10.PROBE_SCRIPT.read_text(),json.dumps(addrs),str(v.targets[dst]["port"]))
            result=c.v10.judge(rows,addrs,allow)
            observed="connected" if all(r["result"]=="connected" for r in rows) else "timeout" if all(r["result"]=="timeout" for r in rows) else "mixed"
            self.net_rows.append({"case_id":i,"source":src,"target":dst,"target_mode":mode,"expected":"allow" if allow else "block","observed":observed,"attempts":rows})
            if not result:return "FAIL","Unexpected live connectivity result",20,len(self.net_rows)
        for _,src,dst,mode,_ in c.cases10()[1:4]:
            addrs=c.v10.expected_addresses(v.targets[dst],mode)
            if not c.v10.judge(v.exec_python(src,c.v10.PROBE_SCRIPT.read_text(),json.dumps(addrs),str(v.targets[dst]["port"])),addrs,True):
                return "FAIL","Positive TCP control failed after negatives",20,len(self.net_rows)
        after=v.v.snapshot()
        ok=self.network_records(self.net_rows,v.targets) and not any(c.v9.delta(before[r],after[r]) for r in before)
        return "PASS" if ok else "FAIL","20 logical paths: 4 allowed/16 blocked; positive controls repeated; no application trace from TCP tests",20,len(self.net_rows)
    def correlation(self):
        deadline=time.monotonic()+90
        expect=sum(bool(r["trace_id"]) for r in self.edge_rows)
        while time.monotonic()<deadline:
            p,events=self.base.read_snapshot()
            self.payload,self.events,self.snapshot_raw=p,events,self.base.snapshot_raw
            if verify_trace(p,events,self.edge_rows):
                bad={"policy_drift","backend_unknown","correlation_gap","unexpected_execution","decision_conflict","collector_degraded","policy_unavailable"}
                if any(f["origin"]=="live" and f["code"] in bad for f in p["findings"]):
                    return "FAIL","Unexpected live security finding or correlation gap",expect,0
                if not preserved(self.reference[1],p):return "FAIL","Prior evidence lost",expect,0
                return "PASS","All app-reaching traces independently reconstructed; gateway-only rejections have no PEP dispatch",expect,expect
            time.sleep(5)
        return "INCONCLUSIVE","Collector did not reconstruct all traces in bounded polling window",expect,0
    def stable(self):
        original=(copy.deepcopy(self.base.ids),self.base.pod_uid,self.base.pvc_uid,self.base.pod_name,copy.deepcopy(self.probe_ids))
        old=self.payload
        for fn in (self.protected,self.base.no_service,self.base.namespace_inventory,self.base.live_objects,self.base.rbac):
            ok,msg=fn()
            if not ok:return ok,msg
        current=(self.base.ids,self.base.pod_uid,self.base.pvc_uid,self.base.pod_name,self.probe_ids)
        if original!=current:return False,"Resource identities changed during exercise"
        p,events=self.base.read_snapshot()
        if not preserved(old,p) or not verify_trace(p,events,self.edge_rows):return False,"Evidence changed after correlation"
        self.payload,self.events,self.snapshot_raw=p,events,self.base.snapshot_raw
        return True,"Stable reviewed live state, all new trace evidence retained"
    def recover(self):
        prior,old=self.reference
        pass_=self.base.pod_uid!=prior["pod_uid"] and self.base.pvc_uid==prior["pvc_uid"] and self.payload["store_id"]==old["store_id"] and preserved(old,self.payload)
        self.recovery_count=old["event_count"] if pass_ else 0
        return "PASS" if pass_ else "FAIL","Approved replacement retained store ID and every prior observation; probes absent",old["event_count"],self.recovery_count
    def prior_outage(self):
        m=self.base.v.v.m8
        path=self.a.evidence_dir/m["run_id"]
        rows=[json.loads(line) for line in read_bounded(path/"sanitized-events.jsonl").splitlines()]
        outage=[r for r in rows if r["run_id"]==m["runs"]["outage"]]
        recovery=[r for r in rows if r["run_id"]==m["runs"]["recovery"]]
        c.v8.records8(outage,"outage",m["runs"]["outage"],m["revision"])
        c.v8.records8(recovery,"recovery",m["runs"]["recovery"],m["revision"])
        if len(outage)!=4 or len(recovery)!=4 or any(r["backend_event_id"] is not None for r in outage):return "FAIL","Historical outage/recovery proof mismatch",8,len(outage)+len(recovery)
        self.outage_count=8
        return "PASS","Historical accepted Gate 08: four 503 fail-closed and four recovery receipts; no new PDP outage induced",8,8
    def metadata(self):
        b=self.base
        totals={pm["phase"]:{"edge_cases":pm["edge_case_count"],"receipts":pm["matched_backend_receipts"],"network_cases":pm["network_case_count"],"app_traces":45 if pm["phase"]=="preflight" else 40} for pm,_ in reversed(self.prior)}
        totals[self.phase]={"edge_cases":len(self.edge_rows),"receipts":self.matches,"network_cases":len(self.net_rows),"app_traces":sum(bool(r.get("trace_id")) for r in self.edge_rows)}
        return {"plan":self.plan,"policy_revision":self.revision,
                "previous_run":self.a.previous_run,"previous_manifest_sha256":self.a.previous_manifest_sha256,
                "ids":b.ids if b else {},"pod_uid":b.pod_uid if b else None,"pod_name":b.pod_name if b else None,
                "pvc_uid":b.pvc_uid if b else None,"store_id":self.payload["store_id"] if self.payload else None,
                "event_count":len(self.events),"edge_case_count":len(self.edge_rows),"edge_status_counts":status_counts(self.edge_rows),
                "matched_backend_receipts":self.matches,"network_case_count":len(self.net_rows),
                "probe_ids":self.probe_ids,"retained_event_count":self.recovery_count,"historical_outage_recovery_cases":self.outage_count,
                "local_unit_summary":self.unit_summary,"phase_totals":totals}
    def rows(self):
        return [{"kind":k,"record":r} for k,rs in (("edge",self.edge_rows),("network",self.net_rows)) for r in rs]

def offline_policy(a):
    status,msg=opa_pin(a.opa_cli,a.offline_opa_version)
    if status!="PASS":return status,msg,1,0
    # Build the exact policy source chain with a synthetic token, never real credentials.
    from release_gate06 import build_chain
    cfg4={"opa_version":a.offline_opa_version,"opa_image":"example.invalid/opa@sha256:"+"a"*64}
    cfg5={"gate04_run_id":"fixture-only","gate04_acceptance_ref":"fixture","policy_review_ref":"fixture"}
    cfg6={"gate05_run_id":"fixture-only","gate05_acceptance_ref":"fixture","iam_review_ref":"fixture"}
    r4,raw4=c.previous_release.release_data(cfg4,"A"*43)
    old4={"revision":r4,"configmap_name":c.previous_release.manifest_name(r4)}
    r5,raw5=c.release5.successor(cfg4,cfg5,old4,raw4)
    releases=build_chain(cfg4,cfg5,cfg6,r5,raw5)
    _,raw=c.release8(*releases["restored"])
    c.v8.r8.policy_suite(a,cfg4,raw)
    return "PASS","Exact approved OPA CLI, synthetic release strict check and tests; no cloud",1,1
