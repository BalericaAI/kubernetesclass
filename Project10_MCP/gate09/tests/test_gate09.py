"""Synthetic fixtures are not live evidence. No cloud calls."""
import copy,json,socket,sys,unittest,uuid,re
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
BASE=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(BASE/n) for n in ("gate09/scripts","gate08/tests","gate07/tests","gate06/tests","gate05/tests","gate04/tests","gate02/src")]
import gate09_common as g
from validate_gate09 import matrix,correlate_rate,expected_tcp
from network_probe import connect,endpoints
from test_gate05 import fixture
from test_gate06 import jwt_fixture
from gate07_common import Gate07Settings
from gate08_common import Gate08Settings
from oauth_contracts import Settings as OAuthSettings
from gate01_common import DNS
def cfg_fixture():
    g1=SimpleNamespace(dns=DNS(mode="pod-selector",namespace="kube-system",labels={"k8s-app":"kube-dns"}),google_api_cidr="199.36.153.8/30",
        project="example-project",vertex_location="us-central1",model_id="gemini-example",probe_image="example/probe@sha256:"+"d"*64)
    g2=SimpleNamespace(image="example/mcp@sha256:"+"a"*64);g4=SimpleNamespace(image="example/nginx@sha256:"+"b"*64)
    return g1,g2,g4
def plan():
    return {"autopilot":False,"google_api_ip":"199.36.153.8","targets":{k:{"service_ip":"10.0.0."+str(i+1),"service_port":sp,"pod_ip":"10.1.0."+str(i+1),"pod_port":tp,"fqdn":n+"."+ns+".svc.cluster.local"}
       for i,(k,(n,ns,sp,tp,_)) in enumerate(g.TARGETS.items())}}
def fixture_rows(source,p):
    rows=[{"event":"tcp_probe","target":t,"kind":k,"ip":ip,"port":port,"round":i,"result":expected_tcp(source,t),
        "elapsed_ms":2500 if expected_tcp(source,t)=="timeout" else 6} for t,k,ip,port in endpoints(p) for i in (1,2)]
    if source in ("gateway","mcp","agent"):rows.append({"event":"dns_probe","target":{"gateway":"mcp","mcp":"pki","agent":"gateway"}[source],"status":"PASS"})
    if source=="vertex":rows.append({"event":"vertex_probe","status":"PASS","detail":"metadata_ADC_nonempty_response"})
    rows.append({"event":"probe_complete","status":"RECORDED"})
    return rows
class Gate09(unittest.TestCase):
    def test_exact_matrix_and_reject_drift(self):
        p=plan()
        self.assertEqual(sum(len(matrix(s,fixture_rows(s,p),p)) for s in g.SOURCES),320)
        rows=fixture_rows("agent",p);bad=next(r for r in rows if r.get("target")=="mcp" and r["event"]=="tcp_probe")
        self.assertEqual(bad["result"],"timeout")
        bad["result"]="connected"
        with self.assertRaises(ValueError):matrix("agent",rows,p)
        rows=fixture_rows("agent",p);rows.pop(0)
        with self.assertRaises(ValueError):matrix("agent",rows,p)
        rows=fixture_rows("agent",p);rows[0]["ip"]="10.2.3.4"
        with self.assertRaises(ValueError):matrix("agent",rows,p)
    def test_actual_local_tcp(self):
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as server:
            server.bind(("127.0.0.1",0));server.listen()
            port=server.getsockname()[1]
            self.assertEqual(connect("127.0.0.1",port)["result"],"connected")
        self.assertEqual(connect("127.0.0.1",port)["result"],"refused")
    def test_actual_generated_gateway_and_isolated_probe_specs(self):
        g1,g2,g4=cfg_fixture();_,directory,_,_,_=jwt_fixture()
        with TemporaryDirectory() as d:
            _,_,certs,_=fixture(d);certs.update({"other-client":certs["other-peer"],"keycloak":certs["mcp-server"],"opa":certs["gateway"],
                "pdp-client":certs["upstream-client"],"bootstrap-root":certs["root"]})
            g7=Gate07Settings(run_id="1111111111",opa_image="example/opa@sha256:"+"c"*64)
            prev=OAuthSettings(run_id="2222222222",keycloak_image="example/kc@sha256:"+"e"*64)
            old=g.g8.objects(Gate08Settings(run_id="3333333333"),g1,g2,g4,prev,g7,certs,directory)
            s=old["00-config.json"][0]["data"]["nginx.conf"];new=g.harden_nginx(s)
            for directive in ("ssl_verify_client on;","proxy_ssl_verify on;","proxy_pass_request_headers off;","proxy_set_header X-P10-Client-Certificate $ssl_client_escaped_cert;","client_max_body_size 16k;","client_body_timeout 8s;"):
                self.assertIn(directive,new)
            self.assertIn("limit_req_zone $p10_client_identity zone=p10_identity_rate:1m rate=5r/s;",new)
            self.assertIn('rate_limit":"$limit_req_status"',new)
            cfg=g.Settings(run_id="0123456789");facts={"dataplane_v2":True}
            ps=g.policy_sets(cfg,g1,facts);self.assertEqual(len(ps),5)
            self.assertNotIn("0.0.0.0/0",json.dumps(ps))
            self.assertIn("169.254.169.254/32",json.dumps(ps));self.assertIn("169.254.169.252/32",json.dumps(g.policy_sets(cfg,g1,{"dataplane_v2":False})))
            groups=g.groups(cfg,g1,g2,plan(),certs,directory,facts)
            for job in groups["03-network-jobs.json"]:
                spec=job["spec"]["template"]["spec"]
                self.assertEqual(spec["readinessGates"],[{"conditionType":g.GATE}])
                self.assertFalse(spec["automountServiceAccountToken"])
                self.assertFalse(any("secret" in v for v in spec["volumes"]))
                self.assertTrue(spec["containers"][0]["securityContext"]["readOnlyRootFilesystem"])
            rate=groups["04-rate-job.json"][0]["spec"]["template"]["spec"]
            self.assertEqual([v["secret"]["secretName"] for v in rate["volumes"] if "secret" in v],[g.RATE_SECRET])
            self.assertEqual(next(v for v in rate["volumes"] if v["name"]=="rotation")["emptyDir"]["medium"],"Memory")
    def test_public_only_refresh_from_predecessor_evidence(self):
        from test_gate04 import create_cert
        from gateway_contracts import ROOT_CN,CLIENT_CA_CN,INFRA_CA_CN,name,pem,ExtendedKeyUsageOID,fingerprint
        from upstream_contracts import PROFILE
        from oauth_contracts import OTHER,KC_HOST
        from policy_contracts import OPA_HOST,PDP_CLIENT
        from cryptography.hazmat.primitives.asymmetric import ec
        g1,g2,g4=cfg_fixture();g2.run_id="1111111111"
        _,directory,_,_,_=jwt_fixture()
        key=lambda:ec.generate_private_key(ec.SECP384R1())
        with TemporaryDirectory() as loc:
            root=Path(loc);pub=root/"public";old=root/"old";fresh=root/"fresh"
            for p in (pub,old,fresh):p.mkdir()
            rk,ck,ik,bk=key(),key(),key(),key()
            rc=create_cert(rk,ROOT_CN,name(ROOT_CN),rk,True,1)
            cc=create_cert(ck,CLIENT_CA_CN,rc.subject,rk,True,0)
            ic=create_cert(ik,INFRA_CA_CN,rc.subject,rk,True,0)
            bc=create_cert(bk,"fixture-bootstrap",name("fixture-bootstrap"),bk,True,0)
            for n,c in (("root",rc),("pki-client",cc),("pki-infra",ic),("bootstrap-root",bc)):(pub/(n+".crt")).write_bytes(pem(c))
            profile={**PROFILE,"other-client":(OTHER,"client_ca",ExtendedKeyUsageOID.CLIENT_AUTH),"keycloak":(KC_HOST,"infra_ca",ExtendedKeyUsageOID.SERVER_AUTH),
                     "opa":(OPA_HOST,"infra_ca",ExtendedKeyUsageOID.SERVER_AUTH),"pdp-client":(PDP_CLIENT,"infra_ca",ExtendedKeyUsageOID.CLIENT_AUTH)}
            oldfp={}
            for folder in (old,fresh):
                for slug,(cn,ca,eku) in profile.items():
                    issuer,signer=(cc,ck) if ca=="client_ca" else (ic,ik)
                    c=create_cert(key(),cn,issuer.subject,signer,eku=eku)
                    (folder/(slug+".crt")).write_bytes(pem(c));(folder/(slug+"-chain.crt")).write_bytes(pem(c)+pem(issuer))
                    if folder==old and slug in g.g8.SECRETS:oldfp[slug]=fingerprint(c)
            d=root/"directory.json";d.write_text(directory.model_dump_json())
            a=SimpleNamespace(public=str(pub),leaves=str(old),fresh_leaves=str(fresh),directory=str(d))
            cfgs={3:{"image":"example/bao@sha256:"+"a"*64,"storage_class":"standard-rwo"},4:{"image":g4.image,"run_id":"1234567890"},5:{"run_id":"2234567890"},
                  6:{"keycloak_image":"example/kc@sha256:"+"c"*64,"run_id":"3234567890"},7:{"opa_image":"example/opa@sha256:"+"d"*64,"run_id":"4234567890"},8:{"run_id":"5234567890"}}
            for i in range(1,9):
                cfg=root/(str(i)+".json");cfg.write_text(json.dumps(cfgs.get(i,{})));setattr(a,f"gate{i:02}_config",str(cfg))
                rp=root/(str(i)+"-report.json");rp.write_text("{}");setattr(a,f"gate{i:02}_report",str(rp))
            cfg=root/"09.json";cfg.write_text('{"run_id":"6234567890"}');a.config=str(cfg)
            def report(path,gate,config):
                i=int(gate);facts={}
                if i==3:facts={"public_root_sha256":fingerprint(rc),"issuing_ca_sha256":{"pki-client":fingerprint(cc),"pki-infra":fingerprint(ic)}}
                if i==8:facts={"directory_sha256":g.digest(d),"policy_revision":g.g7.catalog(directory).revision,"consecutive_spki_changes_per_identity":3,"distinct_public_keys":9,"leaf_fingerprints":oldfp}
                return str(i),{f"gate{i-1:02}_evidence_sha256":str(i-1),"facts":facts}
            checks=[]
            def pre(*args):
                args[-1].append({"status":"PASS"});return g1,"fixture","1",{"autopilot":False,"dataplane_v2":True}
            with patch.object(g.g2c,"gate01_guard",side_effect=pre),patch.object(g.g2c,"load_settings",return_value=(g2,"fixture")),patch.object(g.g3c,"previous_report",side_effect=report):
                _,_,_,facts,certs,per,op,active,upgrade,_=g.load(a,checks)
            self.assertEqual(set(upgrade),{"00-config.json","01-policies.json","02-keycloak.json","03-opa.json","04-mcp.json","05-gateway.json"})
            self.assertEqual(len(upgrade["00-config.json"]),4)
            self.assertNotEqual(facts["infrastructure_leaf_fingerprints"],oldfp)
            deps=[x for x in active if x["kind"]=="Deployment"]
            self.assertEqual(len(deps),7)
            gw=next(x for x in deps if x["metadata"]["name"]=="mcp-gateway")
            self.assertIn("p10-gate09-nginx",json.dumps(gw))
            self.assertNotIn('"secretName": "p10-gate08-',json.dumps(deps))
            self.assertIn("p10-gate07-policy",json.dumps(deps))
            self.assertTrue(all(p.suffix==".crt" for p in fresh.iterdir()))
    def test_ready_endpoint_snapshot(self):
        g1,_,_=cfg_fixture();g1.context="fixture"
        p=plan()
        def kget(_,kind,name=None,ns=None):
            t=next(k for k,v in g.TARGETS.items() if v[1]==ns);n,ns,sp,tp,l=g.TARGETS[t];x=p["targets"][t]
            if kind=="service":
                return {"metadata":{"uid":"svc-"+t},"spec":{"type":"ClusterIP","selector":l,"ports":[{"port":sp,"targetPort":tp}],"clusterIP":x["service_ip"]}}
            return {"items":[{"metadata":{"uid":"pod-"+t,"labels":l},"status":{"phase":"Running","podIP":x["pod_ip"],"conditions":[{"type":"Ready","status":"True"}]}}]}
        def slice_(args):
            ns=args[args.index("-n")+1];t=next(k for k,v in g.TARGETS.items() if v[1]==ns)
            return {"items":[{"endpoints":[{"conditions":{"ready":True},"targetRef":{"uid":"pod-"+t},"addresses":[p["targets"][t]["pod_ip"]]}]}]}
        with patch.object(g,"kget",side_effect=kget),patch.object(g,"cmd_json",side_effect=slice_):
            self.assertEqual(len(g.snapshot(g1,{"autopilot":False})["targets"]),7)
        def bad(*args):
            r=slice_(*args);r["items"][0]["endpoints"].append({"conditions":{"ready":True},"targetRef":{"uid":"probe"},"addresses":["10.1.3.4"]});return r
        with patch.object(g,"kget",side_effect=kget),patch.object(g,"cmd_json",side_effect=bad):
            with self.assertRaises(ValueError):g.snapshot(g1,{"autopilot":False})
    def test_rate_evidence_correlates_and_rejects_forwarded_denial(self):
        cert={"event":"rate_cert","serial":"AA","spki_sha256":"a"*64,"cert_sha256":"b"*64};rows=[cert];gw=[];mcp=[];backend=[]
        principal={"client_id":"p10-agent","subject":"fixture"};rev="c"*64
        def request(status,kind):
            gid=uuid.uuid4().hex;pid=uuid.uuid4().hex;rows.append({"event":"rate_http","kind":kind,"http_status":status,"gateway_request_id":gid,"probe_id":pid})
            gw.append({"event":"gateway_request","request_id":gid,"probe_id":pid,"status":status,"client_verify":"SUCCESS","client_serial":"AA","tls_protocol":"TLSv1.3","identity_allowed":1,
                 "upstream_status":"401" if status==401 else "-","rate_limit":"REJECTED" if status==429 else "PASSED"})
            if status==401:
                mcp.extend([{"event":"edge_certificate_verified","gateway_request_id":gid,"spki_sha256":"a"*64,"client_cert_sha256":"b"*64},{"event":"oauth_decision","gateway_request_id":gid,"decision":"deny","status":401,"reason":"missing_token"}])
            return gid
        request(401,"baseline")
        rejected=request(429,"burst")
        for _ in range(19):request(401,"burst")
        request(413,"body")
        pid=uuid.uuid4().hex;rows.append({"event":"slow_body","probe_id":pid,"elapsed_s":8.1,"response":"closed"})
        gw.append({"event":"gateway_request","probe_id":pid,"request_id":uuid.uuid4().hex,"status":408,"client_verify":"SUCCESS","client_serial":"AA","upstream_status":"-"})
        for phase in ("authorized_before","authorized_after"):
            traces=[]
            for kingdom,allow in (("falcon",True),("lindworm",False)):
                gid=uuid.uuid4().hex;pid=uuid.uuid4().hex;did=str(uuid.uuid4());rid=str(uuid.uuid4())
                t={"kingdom":kingdom,"expected":"allow" if allow else "deny","gateway_request_id":gid,"probe_id":pid,("receipt_id" if allow else "decision_id"):rid if allow else did}
                traces.append(t)
                gw.append({"event":"gateway_request","request_id":gid,"probe_id":pid,"tls_protocol":"TLSv1.3","client_verify":"SUCCESS","client_serial":"AA","status":200,"upstream_status":"200"})
                mcp += [{"event":"edge_certificate_verified","gateway_request_id":gid,"spki_sha256":"a"*64,"client_cert_sha256":"b"*64},
                    {"event":"oauth_decision","gateway_request_id":gid,"decision":"allow","oauth_client":"p10-agent","oauth_subject":"fixture"}]
                b={"gateway_request_id":gid,"policy_revision":rev,"tool":"get_kingdom_status","oauth_client":"p10-agent","oauth_subject":"fixture","resource":{"kind":"kingdom","target":"status","kingdom":kingdom},"decision_id":did}
                mcp.append({"event":"policy_decision",**b,"allow":allow,"reason":"explicit_grant" if allow else "default_deny"})
                if allow:
                    mcp += [{"event":"policy_dispatch",**b},{"event":"policy_receipt",**b,"receipt_id":rid},{"event":"tool_dispatch","request_id":rid}]
                    backend.append({"event":"backend_operation","request_id":rid,"operation":"get_kingdom_status","kingdom":kingdom,"outcome":"success","reason":"simulated"})
            rows.append({"event":phase,"principal":principal,"traces":traces})
        rows.append({"event":"rate_complete","status":"PASS"})
        self.assertEqual(correlate_rate(rows,gw,mcp,backend,principal,rev)["rate_limited"],1)
        mcp.append({"event":"edge_certificate_verified","gateway_request_id":rejected})
        with self.assertRaises(ValueError):correlate_rate(rows,gw,mcp,backend,principal,rev)
if __name__=="__main__":unittest.main()
