"""Tests of local contracts, replay fixtures, persistence, bounded collection and RBAC."""
import pathlib,sys,tempfile,unittest,sqlite3,json,copy
from datetime import datetime,timezone,timedelta
from uuid import uuid4
ROOT=pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate11-security-intelligence"))
from common11 import *
from gate11.schemas import *
from gate11.store import Store,write_snapshot,verify_snapshot
from gate11.correlate import correlate
from gate11.collector import snapshot
sim=module("gate11_sim_test",ROOT/"gates/gate11-security-intelligence/simulate.py")
adv=module("gate11_advisory_test",ROOT/"gates/gate11-security-intelligence/advisory.py")
val=module("gate11_validator_test",ROOT/"gates/gate11-security-intelligence/validate.py")
REV=sim.REV
def config():
    return Config(lab_id="lab07",approved_revision=REV,live_since=(datetime.now(timezone.utc)-timedelta(minutes=5)).isoformat(),poll_seconds=15,targets=[Target(role=r,namespace=n,pod="test-"+r,uid=str(uuid4()),container=c) for r,n,c in (("pep","ops","pep"),("falcon","falcon","kingdoms"),("lindworm","lindworm","kingdoms"))],accepted=[])
def live_deny(c):
    e=PepEvent(event_id=str(uuid4()),trace_id=str(uuid4()),timestamp=utcnow(),event_type="authorization_decision",reason_code="scope_denied",principal="chopper",resource="falcon",operation="delete",decision="deny",policy_revision=REV,http_status=403)
    return parse_live(e.model_dump_json(exclude_none=True),c.targets[0],c.live_since)
class SchemaTests(unittest.TestCase):
    def test_invalid_extra_field(self):
        c=config();e=live_deny(c).payload.event.model_dump(mode="json");e["apikey"]="secret"
        with self.assertRaises(ValueError):parse_live(json.dumps(e),c.targets[0],c.live_since)
    def test_inconsistent_decision(self):
        c=config();e=live_deny(c).payload.event.model_dump(mode="json");e["http_status"]=200
        with self.assertRaises(ValueError):parse_live(json.dumps(e),c.targets[0],c.live_since)
    def test_regular_startup_ignored(self):
        c=config();self.assertIsNone(parse_live("INFO Startup complete",c.targets[0],c.live_since))
    def test_outside_window(self):
        c=config();e=live_deny(c).payload.event.model_dump(mode="json");e["timestamp"]="2020-01-01T00:00:00Z"
        self.assertIsNone(parse_live(json.dumps(e),c.targets[0],c.live_since))
    def test_live_requires_real_uid(self):
        c=config();raw=live_deny(c).model_dump(mode="json");raw["source_ref"]="fake"
        with self.assertRaises(ValueError):Observation.model_validate(raw,strict=True)
    def test_network_has_no_trace(self):
        with self.assertRaises(ValueError):Probe(code="network_blocked",case_id="B01",source_role="chopper",resource="pep",trace_id=str(uuid4()))
class CorrelationTests(unittest.TestCase):
    def test_expected_fixture_codes(self):
        findings=correlate(sim.fixtures(),REV)
        self.assertEqual(len(findings),10)
        self.assertEqual({x["code"] for x in findings},{"authorized_execution","authorization_denied","policy_unavailable","policy_drift","spoof_denied","network_blocked","network_reachable","unexpected_execution","correlation_gap"})
        self.assertEqual({x["origin"] for x in findings},{"synthetic"})
    def test_order_independent(self):
        rows=sim.fixtures();now=utcnow()
        self.assertEqual(correlate(rows,REV,now),correlate(list(reversed(rows)),REV,now))
    def test_pending_not_gap(self):
        t=sim.fixtures()[0];raw=t.model_dump(mode="json");now=utcnow();raw["observed_at"]=now;raw["payload"]["event"]["timestamp"]=now
        e=Observation.model_validate(raw,strict=True)
        self.assertEqual(correlate([e],REV,now),[])
    def test_isolated_origins(self):
        rows=sim.fixtures()[:3];r=rows[1].model_dump(mode="json");r["origin"]="live";r["source_ref"]=r["payload"]["event"]["backend_instance"];rows[1]=Observation.model_validate(r,strict=True)
        codes=[x["code"] for x in correlate(rows,REV)]
        self.assertNotIn("authorized_execution",codes);self.assertEqual(codes.count("correlation_gap"),2)
class StoreTests(unittest.TestCase):
    def test_idempotence_reopen_and_binding(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/"db";s=Store(path,binding="test");rows=sim.fixtures();sid=s.store_id
            self.assertEqual(s.put(rows),len(rows));self.assertEqual(s.put(rows),0);s.close()
            s=Store(path,binding="test");self.assertEqual(s.store_id,sid);self.assertEqual({e.hash for e in s.read_all()},{e.hash for e in rows});s.close()
            with self.assertRaises(ValueError):Store(path,binding="different")
    def test_atomic_capacity(self):
        with tempfile.TemporaryDirectory() as d:
            s=Store(pathlib.Path(d)/"db",limit=1)
            with self.assertRaises(ValueError):s.put(sim.fixtures())
            self.assertEqual(s.read_all(),[]);s.close()
    def test_duplicate_conflict(self):
        with tempfile.TemporaryDirectory() as d:
            s=Store(pathlib.Path(d)/"db");e=sim.fixtures()[0];s.put([e]);r=e.model_dump(mode="json");r["source_ref"]="other"
            with self.assertRaises(ValueError):s.put([Observation.model_validate(r,strict=True)])
            self.assertEqual(s.read_all()[0].hash,e.hash);s.close()
    def test_tampered_row(self):
        with tempfile.TemporaryDirectory() as d:
            s=Store(pathlib.Path(d)/"db");s.put(sim.fixtures());s.conn.execute("UPDATE events SET sha256=?",("0"*64,))
            with self.assertRaises(ValueError):s.read_all()
            s.close()
    def test_snapshot_round_trip_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            f=pathlib.Path(d)/"snapshot.json";write_snapshot(f,{"value":1});self.assertEqual(verify_snapshot(f.read_text()),{"value":1})
            bad=json.loads(f.read_text());bad["payload"]["value"]=2
            with self.assertRaises(ValueError):verify_snapshot(json.dumps(bad))
    def test_healthy_report_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            c=config();s=Store(pathlib.Path(d)/"db");s.put([live_deny(c)])
            p=snapshot(s,c,"healthy",None,utcnow())
            raw=lambda x:canonical({"payload":x,"sha256":digest(x)})
            q,e=val.decode_snapshot(raw(p),c)
            self.assertEqual(len(e),1);self.assertEqual(q["findings"][0]["code"],"authorization_denied")
            p["events"][0]["sha256"]="0"*64
            with self.assertRaises(g1.CheckError):val.decode_snapshot(raw(p),c)
            s.close()
    def test_degraded_is_not_healthy(self):
        with tempfile.TemporaryDirectory() as d:
            c=config();s=Store(pathlib.Path(d)/"db");p=snapshot(s,c,"degraded","collection_or_validation_failed",None)
            self.assertEqual(p["findings"][0]["code"],"collector_degraded")
            with self.assertRaises(g1.CheckError):val.decode_snapshot(canonical({"payload":p,"sha256":digest(p)}),c)
            s.close()
class ManifestTests(unittest.TestCase):
    def test_narrow_roles(self):
        c=config();o=objects11({"lab_id":"lab07"},{"storage_class":"standard-rwo","runtime_image":"reviewed","source_sha256":"hash"},c)
        self.assertEqual(len(o),10)
        for t in c.targets:
            self.assertEqual(o[t.namespace+"-observer-role.yaml"]["rules"],[{"apiGroups":[""],"resources":["pods","pods/log"],"resourceNames":[t.pod],"verbs":["get"]}])
        self.assertEqual({p["kind"] for p in o.values()},{"Role","RoleBinding","ServiceAccount","PersistentVolumeClaim","ConfigMap","Deployment"})
        dep=o["intelligence-deployment.yaml"]["spec"];self.assertEqual(dep["replicas"],1);self.assertEqual(dep["strategy"]["type"],"Recreate")
        self.assertFalse(dep["template"]["spec"]["automountServiceAccountToken"])
        self.assertIn("serviceAccountToken",dep["template"]["spec"]["volumes"][-1]["projected"]["sources"][0])
    def test_advisory_only_counts(self):
        findings=correlate(sim.fixtures(),REV);rows=adv.counts({"findings":findings})
        self.assertEqual(set(rows[0]),{"origin","code","severity","count"})
        self.assertIn("review_with_human",adv.default(rows).next_steps)
        findings[0]["code"]="untrusted raw content"
        with self.assertRaises(ValueError):adv.counts({"findings":findings})
if __name__=="__main__":unittest.main()
