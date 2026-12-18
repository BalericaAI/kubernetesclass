"""Synthetic control plane and evidence tests; never contacts Kubernetes/GCP."""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate02-backends"))
import common
import render
import validate as v
from common import g1, probe

# Use the exact Gate 01 config contract and approved-form synthetic fixture.
G1_TEST=ROOT/"tests/unit/test_gate01_validator.py"
sp=importlib.util.spec_from_file_location("g1_fixture",G1_TEST)
g1fixture=importlib.util.module_from_spec(sp)
sp.loader.exec_module(g1fixture)


def store_report(evidence,run,meta,required,files):
    folder=evidence/run
    folder.mkdir(parents=True)
    meta=dict(meta,run_id=run)
    (folder/"run-metadata.json").write_text(json.dumps(meta))
    (folder/"gate-results.json").write_text(json.dumps({"status":"PASS","checks":[{"check_id":x,"status":"PASS","mandatory":True} for x in required]}))
    for name in files-{"run-metadata.json","gate-results.json"}:
        (folder/name).write_text("synthetic test fixture")
    (folder/"sha256-manifest.txt").write_text("".join(f"{hashlib.sha256((folder/name).read_bytes()).hexdigest()}  {name}\n" for name in sorted(files)))
    return folder


class TestValidator(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name)
        self.evidence=self.base/"evidence"
        self.lab=g1.validate_config(g1fixture.config())
        self.cfg={"gate01_run_id":"gate01-lab-07-TEST","gate01_acceptance_ref":"instructor-fixture",
                  "kingdoms_image":"example.invalid/kingdoms@sha256:"+"a"*64,
                  "python_base_image":"example.invalid/python@sha256:"+"b"*64,
                  "image_review_ref":"image-fixture","maximum_probe_age_minutes":60}
        self.uids={n:str(uuid4()) for n in g1.NAMESPACES}
        required={f"G01-{n:02}" for n in range(1,10)} | {"G01-10S","G01-11S","G01-12","G01-16","G01-10D1","G01-11D1"}
        required|={f"G01-13.{i}" for i in range(1,7)}|{f"G01-15.{i}" for i in range(1,6)}
        self.g1folder=store_report(self.evidence,self.cfg["gate01_run_id"],
                     {"gate":"01","phase":"final","lab_id":self.lab["lab_id"],"namespace_uids":self.uids,
                      "configuration_sha256":common.config_hash(self.lab)},required,common.FILES)
        self.lab_path=self.base/"lab.yaml"
        self.cfg_path=self.base/"gate.yaml"
        self.lab_path.write_text(json.dumps(self.lab))
        self.cfg_path.write_text(json.dumps(self.cfg))
        self.plan_path=self.base/"rendered/plan.json"

    def make_validator(self,phase="preflight",baseline=None):
        return v.Gate02(self.lab,self.cfg,phase,self.evidence,self.plan_path,baseline)

    def test_gate01_evidence_and_config_match(self):
        self.assertEqual(common.gate01_metadata(self.evidence,self.lab,self.cfg)["namespace_uids"],self.uids)

    def test_tampered_gate01_evidence(self):
        (self.g1folder/"gate-report.md").write_text("changed")
        with self.assertRaises(g1.CheckError):
            common.gate01_metadata(self.evidence,self.lab,self.cfg)

    def test_gate01_config_mismatch(self):
        lab=copy.deepcopy(self.lab)
        lab["minimum_ready_nodes"]=2
        with self.assertRaises(g1.CheckError):
            common.gate01_metadata(self.evidence,lab,self.cfg)

    def test_render_and_plan(self):
        count=render.render(self.lab_path,self.cfg_path,self.plan_path.parent,self.evidence)
        self.assertEqual(count,7)
        plan=common.load_plan(self.plan_path,self.lab,self.cfg)
        self.assertTrue(probe.canonical_uuid(plan["probe_run_id"]))
        self.assertIn(self.cfg["kingdoms_image"],(self.plan_path.parent/"kingdoms/falcon-deployment.yaml").read_text())
        self.assertIn(self.cfg["kingdoms_image"],(self.plan_path.parent/"kingdoms/lindworm-deployment.yaml").read_text())
        with self.assertRaises(FileExistsError):
            render.render(self.lab_path,self.cfg_path,self.plan_path.parent,self.evidence)

    def test_gate02_wrong_context_stops(self):
        chk=self.make_validator()
        with patch.object(v.shutil,"which",return_value="/fake"),patch.object(g1,"run_command",return_value=(0,"wrong")) as command:
            chk.run()
        self.assertEqual(chk.results[-1].status,"FAIL")
        self.assertEqual(chk.results[-1].check_id,"G02-03")
        command.assert_called_once_with(["kubectl","config","current-context"],25)

    def test_missing_gate01_blocks_before_any_cli(self):
        (self.g1folder/"sha256-manifest.txt").unlink()
        with patch.object(g1,"run_command") as command:
            chk=self.make_validator();chk.run()
        self.assertEqual(chk.results[-1].status,"INCONCLUSIVE")
        command.assert_not_called()

    def test_recovery_comparison(self):
        chk=self.make_validator("verify")
        chk.backends={r:{"uid":str(uuid4()),"name":r+"-pod"} for r in probe.PORTS}
        chk.deployment_uids={r:str(uuid4()) for r in probe.PORTS}
        chk.plan={"probe_run_id":str(uuid4())}
        chk.probe_uid=str(uuid4())
        # Populate the required successful result IDs in this synthetic baseline.
        for ident in [f"G02-{n:02}" for n in range(1,9)]+["G02-09.1","G02-09.2","G02-09.3","G02-11.1","G02-11.2","G02-12","G02-13"]:
            chk.results.append(g1.Result(ident,"synthetic",[],"PASS","test"))
        self.assertEqual(v.write_report(chk,self.evidence),0)
        run=next(p.name for p in self.evidence.iterdir() if p.name.startswith("gate02-"))
        final=self.make_validator("final",run)
        final.backends=copy.deepcopy(chk.backends)
        final.backends["falcon"]["uid"]=str(uuid4())
        final.deployment_uids=chk.deployment_uids
        final.plan={"probe_run_id":str(uuid4())}
        final.probe_uid=str(uuid4())
        self.assertTrue(final.recovery()[0])
        final.backends["falcon"]["uid"]=chk.backends["falcon"]["uid"]
        self.assertFalse(final.recovery()[0])

    def test_report_failure_and_inconclusive(self):
        chk=self.make_validator()
        chk.results.append(g1.Result("G02-X","synthetic",[],"FAIL","test"))
        self.assertEqual(v.write_report(chk,self.evidence),1)
        chk.results[0].status="INCONCLUSIVE"
        self.assertEqual(v.write_report(chk,self.evidence),2)

    def test_hardening_contract(self):
        # Construct a minimal valid Pod contract without a YAML dependency.
        spec={"serviceAccountName":"falcon-sa","automountServiceAccountToken":False,
              "securityContext":{"runAsNonRoot":True,"runAsUser":65532,"runAsGroup":65532,"seccompProfile":{"type":"RuntimeDefault"}},
              "containers":[{"name":"kingdoms","image":self.cfg["kingdoms_image"],
                 "env":[{"name":"KINGDOM","value":"falcon"},{"name":"PORT","value":"12000"},{"name":"POD_UID","valueFrom":{"fieldRef":{"fieldPath":"metadata.uid"}}}],
                 "ports":[{"name":"http","containerPort":12000}],
                 "securityContext":{"allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True,"capabilities":{"drop":["ALL"]}},
                 "resources":{"requests":{"cpu":"100m","memory":"128Mi"},"limits":{"cpu":"500m","memory":"256Mi"}},
                 "startupProbe":{"httpGet":{"path":"/healthz","port":"http"}},"livenessProbe":{"httpGet":{"path":"/healthz","port":"http"}},
                 "readinessProbe":{"httpGet":{"path":"/readyz","port":"http"}}}]}
        self.assertTrue(v.backend_spec(spec,"falcon",self.cfg["kingdoms_image"]))
        spec["containers"][0]["securityContext"]["privileged"]=True
        self.assertFalse(v.backend_spec(spec,"falcon",self.cfg["kingdoms_image"]))


if __name__=="__main__":
    unittest.main()
