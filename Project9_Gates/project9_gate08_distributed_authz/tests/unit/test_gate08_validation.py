import json,sys,unittest
from pathlib import Path
from uuid import uuid4
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate08-distributed-authz"))
from common8 import release8,module,source8,canonical
v=module("validate08_tests",ROOT/"gates/gate08-distributed-authz/validate.py")
from pep.telemetry import make_event
from gate08.live_probe import cases
REV="sha256:"+"a"*64
class EvidenceTests(unittest.TestCase):
    def fixtures(self,mode):
        run=str(uuid4()); rows=[];logs={"falcon":[],"lindworm":[]};backends={r:{"uid":str(uuid4()),"name":r} for r in logs}
        from test_gate08_transport import receipt,ROUTES,METHODS
        for i,(p,r,o,s) in enumerate(cases(mode)):
            t=str(uuid4());common={"principal":p,"resource":r,"operation":o};bid=None
            if s==200:
                rc=receipt(ROUTES[METHODS[o],f"/{r}/{o}"],t);rc["backend_instance"]=backends[r]["uid"];bid=rc["event_id"];logs[r].append(json.dumps(rc))
                events=[make_event(t,"authorization_decision","explicit_allow",decision="allow",policy_revision=REV,**common),
                        make_event(t,"execution_outcome","backend_success",execution_outcome="success",backend_event_id=bid,policy_revision=REV,http_status=200,**common)]
            elif s==403:events=[make_event(t,"authorization_decision","scope_denied",decision="deny",policy_revision=REV,http_status=403,**common)]
            else:events=[make_event(t,"authorization_decision","policy_unavailable",decision="indeterminate",http_status=503,**common)]
            rows.append(dict(run_id=run,case_id=i,principal=p,resource=r,operation=o,trace_id=t,status=s,dispatches=int(s==200),backend_event_id=bid,events=[e.model_dump(mode="json",exclude_none=True) for e in events]))
        return rows,{r:"\n".join(x) for r,x in logs.items()},backends,run
    def test_receipts_and_matrix(self):
        for mode,count in (("baseline",18),("outage",0),("recovery",4)):
            rows,logs,backends,run=self.fixtures(mode)
            self.assertEqual(v.correlate8(v.records8(rows,mode,run,REV),logs,backends),count)
    def test_missing_duplicate_or_denied_receipt(self):
        rows,logs,backends,run=self.fixtures("baseline")
        with self.assertRaises(v.g1.CheckError):v.correlate8(rows,{"falcon":"","lindworm":logs["lindworm"]},backends)
        with self.assertRaises(v.g1.CheckError):v.correlate8(rows,{**logs,"falcon":logs["falcon"]+"\n"+logs["falcon"]},backends)
        rec=json.loads(logs["falcon"].splitlines()[0]); denied=next(x for x in rows if x["status"]==403)
        rec["trace_id"]=denied["trace_id"]
        with self.assertRaises(v.g1.CheckError):v.correlate8(rows,{**logs,"falcon":logs["falcon"]+"\n"+json.dumps(rec)},backends)
    def test_record_tampering(self):
        rows,_,_,run=self.fixtures("baseline");rows[0]["dispatches"]=0
        with self.assertRaises(v.g1.CheckError):v.records8(rows,"baseline",run,REV)
    def test_release_preserves_iam_and_original_rules(self):
        old={"revision":REV,"opa_version":"1.11.0","iam_version":3,"iam_sha256":"b"*64}
        data={"iam":{"test":"unchanged"},"runtime_api":{"token_sha256":"c"*64},"release":{"revision":REV}}
        raw={"authz.rego":"original","api_authz.rego":"api","data.json":canonical(data)}
        meta,new=release8(old,raw)
        self.assertNotEqual(meta["revision"],REV);self.assertEqual(meta["previous_revision"],REV)
        self.assertEqual(json.loads(new["data.json"])["iam"],data["iam"]);self.assertEqual(new["authz.rego"],"original")
        self.assertIn("decision.rego",new);self.assertEqual(release8(old,raw),(meta,new))
    def test_render_and_source(self):
        self.assertRegex(source8(),r"^[0-9a-f]{64}$")
        lab={"lab_id":"class01","dns_target":"kubernetes.default.svc.cluster.local"}
        p2={"kingdoms_image":"lab/kingdom@sha256:"+"b"*64}; c4={"ca_sha256":"c"*64,"opa_image":"lab/opa@sha256:"+"d"*64}
        c7={"pep_image":"lab/pep@sha256:"+"e"*64,"pep_source_sha256":"f"*64}
        c8={"runtime_image":"lab/runtime@sha256:"+"1"*64,"probe_image":"lab/probe@sha256:"+"2"*64,"source_sha256":source8()}
        old={"revision":REV};release={"revision":"sha256:"+"3"*64,"configmap_name":"opa-policy-example"}
        runs={m:str(uuid4()) for m in ("baseline","outage","recovery")}
        objs=v.r8.objects8(lab,p2,c4,c7,c8,old,release,{"data.json":"{}"},runs)
        spec=objs["pep-deployment.yaml"]["spec"]["template"]["spec"]
        self.assertFalse(spec["automountServiceAccountToken"]);self.assertEqual(spec["containers"][0]["image"],c8["runtime_image"])
        for m in runs:self.assertEqual(objs[m+".yaml"]["spec"]["containers"][0]["image"],c8["probe_image"])
        self.assertFalse(any(x["kind"]=="Secret" for x in objs.values()))
