import sys,unittest,uuid
from pathlib import Path
from tempfile import TemporaryDirectory
BASE=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(BASE/"gate07/scripts"),str(BASE/"gate06/tests"),str(BASE/"gate06/scripts"),str(BASE/"gate05/tests"),str(BASE/"gate05/scripts"),str(BASE/"gate04/tests"),str(BASE/"gate04/scripts"),str(BASE/"gate02/src")]
from test_gate06 import jwt_fixture
from test_gate05 import fixture
from gate07_common import catalog
from upstream_contracts import fingerprint,serial_hex,MCP_HOST
from matrix_contract import cases
from validate_gate07 import correlate,MODES
class EvidenceTests(unittest.TestCase):
    def test_exact_observed_inventory_and_tamper(self):
        _,directory,_,v,_=jwt_fixture();rev=catalog(directory).revision
        with TemporaryDirectory() as tmp:
            _,_,certs,_=fixture(tmp);certs["other-client"]=certs["other-peer"]
            peer=fingerprint(certs["upstream-client"])
            gw=[];backends={"falcon":[],"lindworm":[]};results={}
            mcp=[{"event":"oauth_keyset","jwks_sha256":v.jwks_sha256},{"event":"upstream_tls_policy","client_certificate_required":True,
                  "tls_min":"TLSv1_3","tls_max":"TLSv1_3","server_name":MCP_HOST,"server_sha256":fingerprint(certs["mcp-server"]),"approved_peer_sha256":peer}]
            for mode in MODES:
                rows=[]
                for actor,tool,args,expect in cases(mode):
                    p=next(p for p in directory.principals if p.client_id==actor);leaf=certs["client" if actor=="p10-agent" else "other-client"]
                    gid,pid=uuid.uuid4().hex,uuid.uuid4().hex;did=str(uuid.uuid4())
                    target=args.get("key",args.get("service","status" if tool.startswith("get_") else "services"))
                    r={"actor":actor,"tool":tool,"kingdom":args["kingdom"],"target":target,"expected":expect,"gateway_request_id":gid,"probe_id":pid}
                    binding={"oauth_client":actor,"oauth_subject":p.subject};identity={"gateway_request_id":gid,"peer_sha256":peer,"client_cert_sha256":fingerprint(leaf)}
                    gw.append({"event":"gateway_request","request_id":gid,"probe_id":pid,"tls_protocol":"TLSv1.3","client_verify":"SUCCESS","client_serial":serial_hex(leaf),"identity_allowed":1,"status":200,"upstream_status":"200"})
                    mcp.extend([{"event":"oauth_decision",**identity,**binding,"decision":"allow","reason":"verified_identity"},
                                {"event":"upstream_request",**identity,"tls":"TLSv1.3","status":200,"client_identity":p.san,"client_serial":serial_hex(leaf)}])
                    base={"gateway_request_id":gid,"decision_id":did,**binding,"tool":tool,"policy_revision":rev,"resource":{"kingdom":args["kingdom"],"kind":"note" if "key" in args else "service" if "service" in args else "kingdom","target":target}}
                    mcp.append({"event":"policy_decision",**base,"allow":expect=="allow","reason":"explicit_grant" if expect=="allow" else expect})
                    if expect=="allow":
                        rid=str(uuid.uuid4());r["receipt_id"]=rid
                        backend={"request_id":rid,"operation":tool,"kingdom":args["kingdom"]}
                        mcp.extend([{"event":"policy_dispatch",**base},{"event":"policy_receipt",**base,"receipt_id":rid},
                                    {"event":"tool_dispatch",**backend,"outcome":"attempt"},{"event":"tool_decision",**backend,"outcome":"success"}])
                        backends[args["kingdom"]].append({"event":"backend_operation",**backend,"outcome":"success","reason":"simulated"})
                    else:r["decision_id"]=did
                    rows.append(r)
                results[mode]={"traces":rows,"jwks_sha256":v.jwks_sha256}
            gid,pid=uuid.uuid4().hex,uuid.uuid4().hex;results["matrix"]["cross_identity"]={"gateway_request_id":gid,"probe_id":pid,"status":403}
            gw.append({"event":"gateway_request","request_id":gid,"probe_id":pid,"status":403,"upstream_status":"403","client_verify":"SUCCESS","identity_allowed":1,"client_serial":serial_hex(certs["client"])})
            mcp.append({"event":"oauth_decision","gateway_request_id":gid,"decision":"deny","reason":"certificate_token_mismatch","status":403})
            result=correlate(results,gw,mcp,backends,certs,directory,rev)
            self.assertEqual((result["allow_count"],result["deny_count"]),(9,26))
            denied=next(x for x in mcp if x["event"]=="policy_decision" and x["allow"] is False)
            mcp.append({**denied,"event":"policy_dispatch"})
            with self.assertRaises(ValueError):correlate(results,gw,mcp,backends,certs,directory,rev)
