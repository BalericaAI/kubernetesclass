"""Local source/release and decision evidence tests; no cluster or cloud writes."""
from __future__ import annotations
import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate05-rego"))
import gate05_common as c
v=c.module("gate05_validator_test",ROOT/"gates/gate05-rego/validate.py")
sys.path.pop(0)
import release_gate05 as release
from collections import Counter

class Gate05Tests(unittest.TestCase):
    def setUp(self):
        self.c4={"opa_version":"1.2.3","opa_image":"example.invalid/opa@sha256:"+"a"*64}
        self.c5={"gate04_run_id":"gate04-lab-07-FIXTURE","gate04_acceptance_ref":"fixture","policy_review_ref":"fixture"}
        self.token="A"*43
        oldrev,self.raw4=c.previous_release.release_data(self.c4,self.token)
        self.old={"revision":oldrev,"configmap_name":c.previous_release.manifest_name(oldrev)}
        self.new,self.raw=release.successor(self.c4,self.c5,self.old,self.raw4)
    def test_matrix_counts_and_independent_fixture(self):
        fixture=json.loads(c.MATRIX5.read_text())["gate05_expected"]
        self.assertEqual(fixture,v.api.MATRIX)
        self.assertEqual(len({tuple(row[:3]) for row in fixture}),30)
        self.assertEqual(Counter(row[3] for row in fixture),{True:12,False:18})
        self.assertTrue(all(not row[3] for row in fixture if row[2]=="delete"))
    def test_live_plan_counts(self):
        self.assertEqual(len(v.api.cases("replica")),58)
        self.assertEqual(len(v.api.cases("service")),9)
        self.assertEqual(len(v.api.cases("rollback")),35)
        self.assertEqual(Counter(x[-1] for x in v.api.cases("replica")),{"allow":12,"deny":34,"rejected":10,"health":1,"revision":1})
        self.assertTrue(all(x[1] in ("GET","POST") for x in v.api.cases("replica")))
    def test_cross_scope_and_auditors(self):
        table={tuple(x[:3]):x[3] for x in v.api.MATRIX}
        for resource in ("falcon","lindworm"):
            for op in v.api.METHODS:
                self.assertEqual(table["hk-47",resource,op],op in ("read","status"))
                self.assertEqual(table["chewbacca",resource,op],resource=="falcon" and op!="delete")
                self.assertEqual(table["darth-malgus",resource,op],resource=="lindworm" and op!="delete")
    def test_strict_response(self):
        for obj in ({"result":1},{"result":"true"},{"result":None},{"result":True,"role":"admin"},{}):
            self.assertEqual(v.api.classify(200,obj,200,"allow","x"),"invalid_result")
        self.assertEqual(v.api.classify(200,{"result":True},200,"allow","x"),"allow")
        self.assertEqual(v.api.classify(200,{"result":False},200,"deny","x"),"deny")
        self.assertEqual(v.api.classify(401,{"result":True},200,"allow","x"),"unexpected_status")
    def test_release_provenance_and_no_credential(self):
        self.assertNotEqual(self.new["revision"],self.old["revision"])
        self.assertEqual(self.new["previous_revision"],self.old["revision"])
        self.assertEqual(self.raw["api_authz.rego"],self.raw4["api_authz.rego"])
        self.assertTrue(all(self.token not in x for x in self.raw.values()))
        self.assertEqual(json.loads(self.raw["data.json"])["runtime_api"],json.loads(self.raw4["data.json"])["runtime_api"])
        self.assertEqual(set(self.raw),{"authz.rego","api_authz.rego","data.json"})
    def test_release_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            for n,value in self.raw.items(): (p/n).write_text(value)
            (p/"release-metadata.json").write_text(json.dumps(self.new))
            self.assertEqual(release.load5(self.c4,self.c5,self.old,self.raw4,p)[0],self.new)
            (p/"authz.rego").write_text("tampered")
            with self.assertRaises(c.g1.CheckError): release.load5(self.c4,self.c5,self.old,self.raw4,p)
    def test_mutation_checks_require_test_failure(self):
        def completed(code=0,out=""): return subprocess.CompletedProcess(["opa"],code,out,"")
        responses=[completed(out="Version: 1.2.3\n"),completed(),completed(),completed(),completed(2,"FAIL: 1/11"),completed(),completed(2,"FAIL: 1/11")]
        with patch.object(release.subprocess,"run",side_effect=responses) as cli:
            release.run_suite(self.raw,"1.2.3","opa")
            self.assertEqual(cli.call_count,7)
        with patch.object(release.subprocess,"run",side_effect=[completed(out="Version: 1.2.3\n")]+[completed()]*4):
            with self.assertRaises(c.g1.CheckError): release.run_suite(self.raw,"1.2.3","opa")
    def test_missing_cli_stops(self):
        with patch.object(release.subprocess,"run",side_effect=FileNotFoundError):
            with self.assertRaises(c.g1.CheckError): release.run_suite(self.raw,"1.2.3","opa")
    def test_guarded_cutover_and_inverse(self):
        uid=str(uuid4())
        forward,reverse=v.r5.patches(uid,self.old,self.new)
        self.assertEqual([x["op"] for x in forward],["test"]*4+["replace"]*2)
        self.assertEqual(forward[0]["value"],uid)
        self.assertEqual(forward[2]["value"],self.old["configmap_name"])
        self.assertEqual(reverse[2]["value"],self.new["configmap_name"])
        self.assertEqual(reverse[-1]["value"],self.old["revision"])
    def test_evidence_verifies_exact_order_status_and_revision(self):
        run=str(uuid4()); rev=self.new["revision"]
        records=[{"run_id":run,"case_id":i,"http_status":status,"observed":kind,"revision":rev if kind=="revision" else None}
                for i,_,_,_,_,status,kind in v.api.cases("replica")]
        self.assertTrue(v.expected_records(records,"replica",run,rev)[0])
        self.assertFalse(v.expected_records(records[:-1],"replica",run,rev)[0])
        bad=copy.deepcopy(records); bad[1]["revision"]=self.old["revision"]
        self.assertFalse(v.expected_records(bad,"replica",run,rev)[0])
        bad=copy.deepcopy(records); bad[2]["observed"]="deny"
        self.assertFalse(v.expected_records(bad,"replica",run,rev)[0])
    def test_probe_render(self):
        lab={"lab_id":"lab-07","dns_target":"kubernetes.default.svc.cluster.local"}
        sa,pod=v.r5.probe_objects5(lab,{"kingdoms_image":"example.invalid/a@sha256:"+"f"*64},self.new,"fixture-ca",str(uuid4()))
        self.assertEqual(sa["metadata"]["name"],c.PROBE5)
        self.assertEqual(pod["spec"]["serviceAccountName"],c.PROBE5)
        self.assertEqual(pod["spec"]["volumes"][0]["secret"]["secretName"],c.TOKEN5)
        self.assertNotIn(self.token,json.dumps(pod))
    @unittest.skipUnless(shutil.which("opa"),"Real OPA CLI not installed; mandatory on student release")
    def test_real_opa_suite(self):
        import re
        version=subprocess.check_output(["opa","version"],text=True)
        pin=re.search(r"^Version:\s*(\S+)\s*$",version,re.M).group(1)
        release.run_suite(self.raw,pin,"opa")

if __name__=="__main__": unittest.main()
