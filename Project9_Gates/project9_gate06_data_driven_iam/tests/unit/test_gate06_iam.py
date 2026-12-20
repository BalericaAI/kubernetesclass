"""Local Pydantic/fixture/release/evidence regressions; no GCP/K8s calls."""
from __future__ import annotations
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate06-iam-data"))
import gate06_common as c
from iam_schema import IAMError,parse_iam,approved_sequence
v=c.module("gate06_validator_test",ROOT/"gates/gate06-iam-data/validate.py")
sys.path.pop(0)
import release_gate06 as release

class TestGate06(unittest.TestCase):
    def setUp(self):
        self.c4={"opa_version":"1.2.3","opa_image":"example.invalid/opa@sha256:"+"a"*64}
        self.c5={"gate04_run_id":"gate04-lab-07-FIXTURE","gate04_acceptance_ref":"fixture","policy_review_ref":"fixture"}
        self.c6={"gate05_run_id":"gate05-lab-07-FIXTURE","gate05_acceptance_ref":"fixture","iam_review_ref":"fixture"}
        self.token="A"*43
        rev4,raw4=c.previous_release.release_data(self.c4,self.token)
        old4={"revision":rev4,"configmap_name":c.previous_release.manifest_name(rev4)}
        self.old,self.raw5=c.release5.successor(self.c4,self.c5,old4,raw4)
        self.releases=release.build_chain(self.c4,self.c5,self.c6,self.old,self.raw5)
        self.docs=c.sources6()
    def test_strict_schema_accepts_and_dump(self):
        self.assertEqual(parse_iam(json.dumps(self.docs["baseline"]).encode()),self.docs["baseline"])
        self.assertEqual(self.docs["baseline"]["bindings"]["chopper"],{"falcon":"operator","lindworm":"auditor"})
    def test_reject_invalid_data(self):
        good=self.docs["baseline"]
        candidates=[None,[],dict(good,data_version="1"),dict(good,data_version=True),dict(good,data_version=1.0),
                    dict(good,data_version=0),dict(good,schema_version=1),dict(good,schema_version="2"),dict(good,extra=True),
                    dict(good,bindings={"*":{"falcon":"operator"}}),dict(good,bindings={"unknown user":{"falcon":"operator"}}),
                    dict(good,bindings={"chopper":{"*":"operator"}}),dict(good,bindings={"chopper":{"falcon":"admin"}}),
                    dict(good,bindings={"chopper":{"falcon":True}}),dict(good,bindings={"chopper":["operator"]}),
                    dict(good,bindings={f"u{i}":{} for i in range(101)})]
        for bad in candidates:
            with self.subTest(bad=bad),self.assertRaises(IAMError):
                parse_iam(json.dumps(bad).encode())
    def test_duplicate_keys_and_size(self):
        for data in (b'{"schema_version":"1","schema_version":"2","data_version":1,"bindings":{}}',
                     b'{"schema_version":"1","data_version":1,"bindings":{"chopper":{"falcon":"operator","falcon":"auditor"}}}',
                     b'{"schema_version":"1","data_version":NaN,"bindings":{}}',b'{'*65537,b'\xff'):
            with self.subTest(length=len(data)),self.assertRaises(IAMError): parse_iam(data)
    def test_approved_sequence(self):
        approved_sequence(*self.docs.values())
        bad=deepcopy(self.docs["revoked"]); bad["bindings"]["chewbacca"]={}
        with self.assertRaises(IAMError): approved_sequence(self.docs["baseline"],bad,self.docs["restored"])
        bad=deepcopy(self.docs["restored"]); bad["data_version"]=1
        with self.assertRaises(IAMError): approved_sequence(self.docs["baseline"],self.docs["revoked"],bad)
        bad=deepcopy(self.docs["restored"]); bad["bindings"]["chopper"]["lindworm"]="operator"
        with self.assertRaises(IAMError): approved_sequence(self.docs["baseline"],self.docs["revoked"],bad)
    def test_release_chain_exact_same_rego_and_api(self):
        prior=self.old["revision"]; hashes=set()
        for variant,(meta,raw) in self.releases.items():
            self.assertEqual(meta["previous_revision"],prior)
            self.assertEqual(meta["iam_version"],self.docs[variant]["data_version"])
            self.assertEqual(json.loads(raw["data.json"])["iam"],self.docs[variant])
            self.assertEqual(raw["api_authz.rego"],self.raw5["api_authz.rego"])
            self.assertTrue(all(self.token not in s for s in raw.values()))
            self.assertEqual(set(raw),{"authz.rego","api_authz.rego","data.json"})
            hashes.add(meta["source_file_sha256"]["authz.rego"]); prior=meta["revision"]
        self.assertEqual(len(hashes),1)
        self.assertEqual(len({meta["revision"] for meta,_ in self.releases.values()}),3)
    def test_release_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for variant,(meta,raw) in self.releases.items():
                p=root/variant; p.mkdir()
                for n,value in raw.items(): (p/n).write_text(value)
                (p/"release-metadata.json").write_text(json.dumps(meta))
            self.assertEqual(release.load6(self.c4,self.c5,self.c6,self.old,self.raw5,root),self.releases)
            (root/"revoked"/"data.json").write_text("{}")
            with self.assertRaises(c.g1.CheckError): release.load6(self.c4,self.c5,self.c6,self.old,self.raw5,root)
    def test_matrix_and_exact_delta(self):
        fix=json.loads(c.MATRIX6.read_text()); base=fix["gate06_expected"]; revoked=fix["gate06_revoked_expected"]
        self.assertEqual(base,v.api.MATRIX)
        self.assertEqual(len({tuple(x[:3]) for x in base}),40)
        self.assertEqual(Counter(x[3] for x in base),{True:18,False:22})
        self.assertEqual(Counter(x[3] for x in revoked),{True:16,False:24})
        self.assertEqual([(a[:3],a[3],b[3]) for a,b in zip(base,revoked) if a!=b],
                         [(["chopper","lindworm","read"],True,False),(["chopper","lindworm","status"],True,False)])
        for variant,fixture in (("baseline",base),("revoked",revoked),("restored",base)):
            cases={x[0]:x[-1] for x in v.api.cases("replica-"+variant)}
            for u,r,o,w in fixture: self.assertEqual(cases[f"{u}-{r}-{o}"],"allow" if w else "deny")
    def test_case_counts_and_previous_deny_chopper(self):
        for variant in c.VARIANTS:
            self.assertEqual(len(v.api.cases("replica-"+variant)),68)
            self.assertEqual(len(v.api.cases("service-"+variant)),12)
        self.assertEqual(len(v.api.cases("previous")),68)
        previous=[x for x in v.api.cases("previous") if x[0].startswith("chopper-")]
        self.assertEqual(len(previous),10)
        self.assertTrue(all(x[-1]=="deny" for x in previous))
    def test_guarded_chain_and_emergency_rollback(self):
        lab={"lab_id":"lab-07","dns_target":"kubernetes.default.svc.cluster.local"}
        p2={"kingdoms_image":"example.invalid/a@sha256:"+"f"*64}
        uid=str(uuid4())
        files=v.r6.manifests(lab,p2,self.c4,self.c5,self.c6,self.old,self.releases,uid,"fixture-ca")
        prior=self.old
        for variant,(meta,_) in self.releases.items():
            forward=files[variant]["deployment-cutover.json"]
            reverse=files[variant]["emergency-gate05-rollback.json"]
            self.assertEqual(forward[0]["value"],uid)
            self.assertEqual(forward[2]["value"],prior["configmap_name"])
            self.assertEqual(forward[-1]["value"],meta["revision"])
            self.assertEqual(reverse[2]["value"],meta["configmap_name"])
            self.assertEqual(reverse[-1]["value"],self.old["revision"])
            pod=files[variant]["gate06-probe.yaml"]
            self.assertEqual(pod["metadata"]["name"],v.r6.probe_name(variant))
            self.assertEqual(pod["spec"]["containers"][0]["env"][-1],{"name":"IAM_VARIANT","value":variant})
            self.assertNotIn(self.token,json.dumps(files[variant]))
            prior=meta
    def test_mock_opa_sequence_and_failure(self):
        def completed(code=0,out=""): return subprocess.CompletedProcess(["opa"],code,out,"")
        responses=[completed(out="Version: 1.2.3\n")]+[completed()]*6+[completed(),completed(2,"FAIL: 1/13"),completed(),completed(2,"FAIL: 1/13")]
        with patch.object(release.subprocess,"run",side_effect=responses) as cli:
            release.run_suite6(self.releases,"1.2.3","opa")
            self.assertEqual(cli.call_count,11)
        with patch.object(release.subprocess,"run",side_effect=[completed(out="Version: 1.2.3\n")]+[completed()]*8):
            with self.assertRaises(c.g1.CheckError): release.run_suite6(self.releases,"1.2.3","opa")
        with patch.object(release.subprocess,"run",side_effect=FileNotFoundError):
            with self.assertRaises(c.g1.CheckError): release.run_suite6(self.releases,"1.2.3","opa")
    def test_response_evidence_exact(self):
        run=str(uuid4()); rev=self.releases["revoked"][0]["revision"]; mode="replica-revoked"
        rec=[{"run_id":run,"case_id":name,"http_status":status,"observed":kind,"revision":rev if kind=="revision" else None}
            for name,_,_,_,_,status,kind in v.api.cases(mode)]
        self.assertTrue(v.expected_records(rec,mode,run,rev)[0])
        changed=deepcopy(rec); next(x for x in changed if x["case_id"]=="chopper-lindworm-read")["observed"]="allow"
        self.assertFalse(v.expected_records(changed,mode,run,rev)[0])
        self.assertFalse(v.expected_records(rec[:-1],mode,run,rev)[0])
        self.assertEqual(v.api.classify(200,{"result":"true"},200,"allow",rev),"invalid_result")
    def test_predecessor_required_and_exact_stage(self):
        lab={"lab_id":"lab-07"}; ns={c.NS:str(uuid4()),c.PROBE_NS:str(uuid4())}
        ids={x:str(uuid4()) for x in ("deployment","service","serviceaccount","configmap")}
        pods={"p1":str(uuid4()),"p2":str(uuid4())}
        g=v.Gate06(SimpleNamespace(phase="final",evidence_dir=Path("unused"),token=Path("unused"),release_dir=Path("unused"),
                           opa_cli="opa",previous_run=None,manifests=Path("unused")),lab,{}, {},self.c4,self.c5,self.c6)
        g.accepted=ns; g.accepted5={"object_uids":ids}; g.old=self.old; g.releases=self.releases
        with self.assertRaises(c.g1.CheckError): g.stage_evidence(None,"revoked")
        pre="gate06-lab-07-PRE"; base="gate06-lab-07-BASE"; revoked="gate06-lab-07-REVOKED"
        def mk(phase,rel,pr,run):
            obj=deepcopy(ids)
            if phase!="preflight": obj["configmap"]=str(uuid4())
            return {"gate":"06","phase":phase,"lab_id":"lab-07","gate05_run_id":self.c6["gate05_run_id"],
                   "lab_config_sha256":c.config_hash(lab),"gate04_config_sha256":c.config_hash(self.c4),
                   "gate05_config_sha256":c.config_hash(self.c5),"gate06_config_sha256":c.config_hash(self.c6),
                   "opa_image":self.c4["opa_image"],"opa_version":self.c4["opa_version"],"policy_revision":rel["revision"],
                   "previous_revision":rel.get("previous_revision"),"iam_sha256":rel.get("iam_sha256"),"iam_version":rel.get("iam_version"),"api_cases":136 if phase=="preflight" else 148,"namespace_uids":ns,
                   "object_uids":obj,"replica_uids":pods,"ready_endpoint_uids":list(pods.values()),"run_id":run,
                   "probe_run_id":str(uuid4()),"probe_pod_uid":str(uuid4()),"previous_run_id":pr}
        metas={pre:mk("preflight",self.old,None,pre),base:mk("baseline",self.releases["baseline"][0],pre,base),
               revoked:mk("revoked",self.releases["revoked"][0],base,revoked)}
        with patch.object(v,"verify_run",side_effect=lambda _,r,*args:metas[r]):
            self.assertEqual(g.stage_evidence(revoked,"revoked")["phase"],"revoked")
            self.assertEqual([variant for variant,_ in g.history],[None,"baseline","revoked"])
            with self.assertRaises(c.g1.CheckError): g.stage_evidence(base,"revoked")
    @unittest.skipUnless(shutil.which("opa"),"Real OPA CLI not installed; mandatory student gate")
    def test_real_opa(self):
        pin=re.search(r"^Version:\s*(\S+)\s*$",subprocess.check_output(["opa","version"],text=True),re.M).group(1)
        release.run_suite6(self.releases,pin,"opa")

if __name__=="__main__": unittest.main()
