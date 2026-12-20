"""Gate 10 policy and evidence contract checks; local sockets, not a CNI simulator."""
import pathlib,sys,unittest,socket,threading
ROOT=pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"gates/gate10-network-isolation"))
sys.path.insert(0,str(ROOT/"tests/network"))
from common10 import *
from gate10_probe import measure
v=module("gate10_validator_unit",ROOT/"gates/gate10-network-isolation/validate.py")
LAB={"lab_id":"lab07","kong":{"namespace":"kong"}}
C={"kong_selector":{"app.kubernetes.io/name":"kong","app.kubernetes.io/component":"proxy"}}
class PolicyTests(unittest.TestCase):
    def setUp(self):self.p=policies(LAB,C)
    def test_total(self):self.assertEqual(len(self.p),12)
    def test_default_denies_cover_only_protected_ns(self):
        d=[x for x in self.p.values() if x["metadata"]["name"].endswith("default-deny")]
        self.assertEqual({x["metadata"]["namespace"] for x in d},set(PROTECTED))
        for x in d:self.assertEqual(x["spec"],{"podSelector":{},"policyTypes":["Ingress","Egress"],"ingress":[],"egress":[]})
    def test_peer_is_and_not_or(self):
        for p in self.p.values():
            for d,key in (("ingress","from"),("egress","to")):
                for r in p["spec"].get(d,[]):
                    for peer in r[key]:
                        self.assertEqual(set(peer),{"namespaceSelector","podSelector"})
                        self.assertTrue(peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"])
                        self.assertTrue(peer["podSelector"]["matchLabels"])
    def test_exact_kong_ingress(self):
        rule=self.p["ops--gate10-allow-kong-to-pep.yaml"]["spec"]["ingress"][0]
        self.assertEqual(rule["from"],[selector(LAB,"kong",C["kong_selector"])])
        self.assertEqual(rule["ports"],[{"protocol":"TCP","port":8080}])
    def test_pep_bidirectional_policy_contract(self):
        for r in ("opa","falcon","lindworm"):
            ns,_,port=TARGETS[r]
            ingress=self.p[ns+"--gate10-allow-pep-to-"+r+".yaml"]["spec"]
            egress=self.p["ops--gate10-allow-pep-egress-"+r+".yaml"]["spec"]
            self.assertEqual(ingress["ingress"][0]["from"],[selector(LAB,"ops",workload_labels(LAB,"pep"))])
            self.assertEqual(egress["egress"][0]["to"],[selector(LAB,ns,workload_labels(LAB,r))])
            self.assertEqual(ingress["ingress"][0]["ports"],[{"protocol":"TCP","port":port}])
            self.assertEqual(egress["egress"][0]["ports"],[{"protocol":"TCP","port":port}])
    def test_dns_only_pep(self):
        d=self.p["ops--gate10-allow-pep-dns.yaml"]["spec"]
        self.assertEqual(d["podSelector"]["matchLabels"],workload_labels(LAB,"pep"))
        self.assertEqual(d["egress"][0]["to"],[selector(LAB,"kube-system",{"k8s-app":"kube-dns"})])
        self.assertEqual(d["egress"][0]["ports"],[{"protocol":"UDP","port":53},{"protocol":"TCP","port":53}])
    def test_probe_identity_not_pep(self):
        for p in probe_objects(LAB,{"kingdoms_image":"reviewed"}).values():
            self.assertFalse(all(p["metadata"]["labels"].get(k)==x for k,x in workload_labels(LAB,"pep").items()))
            if p["kind"]=="Pod":
                self.assertFalse(p["spec"]["automountServiceAccountToken"]);self.assertFalse(p["spec"].get("volumes"))
    def test_omitted_empty_lists_only(self):
        spec=self.p["ops--gate10-default-deny.yaml"]["spec"];a={k:x for k,x in spec.items() if k not in ("ingress","egress")}
        self.assertTrue(v.policy_spec_matches(a,spec));a["ingress"]=[{}];self.assertFalse(v.policy_spec_matches(a,spec))
class MatrixTests(unittest.TestCase):
    def test_fixed_counts(self):
        c=cases10();self.assertEqual(len(c),20);self.assertEqual(len({x[0] for x in c}),20);self.assertEqual(sum(x[-1] for x in c),4)
        self.assertEqual(sum(x[1]=="chopper" for x in c),8)
    def test_all_replicas(self):
        t={"service_ip":"10.1.1.1","pods":[{"ip":"10.2.2.1"},{"ip":"10.2.2.2"}]}
        self.assertEqual(v.expected_addresses(t,"both"),["10.1.1.1","10.2.2.1","10.2.2.2"])
    def test_timeout_vs_connected(self):
        ip="10.1.1.1"
        rows=[{"address":ip,"result":"timeout"}]*2
        self.assertTrue(v.judge(rows,[ip],False));self.assertFalse(v.judge(rows,[ip],True))
    def test_refusal_and_other_error_inconclusive(self):
        ip="10.1.1.1"
        for result in ("refused","other_error"):
            with self.assertRaises(g1.CheckError):v.judge([{"address":ip,"result":result}]*2,[ip],False)
    def test_missing_attempt_fails(self):
        with self.assertRaises(g1.CheckError):v.judge([{"address":"10.1.1.1","result":"timeout"}],["10.1.1.1"],False)
    def test_wrong_ip_fails(self):
        with self.assertRaises(g1.CheckError):v.judge([{"address":"10.1.1.2","result":"timeout"}]*2,["10.1.1.1"],False)
    def test_bounded_socket(self):
        from unittest.mock import patch
        with patch("socket.create_connection") as m:
            m.side_effect=TimeoutError
            self.assertEqual(measure(["10.0.0.1"],8181),[{"address":"10.0.0.1","result":"timeout"}]*2)
            self.assertEqual(m.call_count,2)
        with self.assertRaises(ValueError):measure(["10.0.0.1"],22)
        with self.assertRaises(ValueError):measure(["example.com"],8181)
if __name__=="__main__":unittest.main()
