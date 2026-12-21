"""Generate offline OPA test fixtures from public directory or deterministic test identities."""
import argparse,json,sys
from pathlib import Path
base=Path(__file__).resolve().parents[2];sys.path[:0]=[str(base/"gate06/scripts"),str(base/"gate02/src")]
from matrix_contract import cases
from policy_contracts import PolicyInput,make_catalog
from oauth_contracts import Directory,CLIENT,OTHER
p=argparse.ArgumentParser();p.add_argument("--output",required=True);p.add_argument("--directory");a=p.parse_args()
directory=Directory.model_validate_json(Path(a.directory).read_bytes()) if a.directory else Directory.model_validate({"principals":[
    {"client_id":"p10-agent","subject":"11111111-1111-4111-8111-111111111111","san":CLIENT},
    {"client_id":"p10-other","subject":"22222222-2222-4222-8222-222222222222","san":OTHER}]})
out=Path(a.output);out.mkdir(exist_ok=False)
for name in ("authz.rego","system_authz.rego"):(out/name).write_text((base/"gate07/policies"/name).read_text())
cat=make_catalog(directory,json.loads((base/"gate07/policies/grants.json").read_text()))
(out/"data.json").write_text(json.dumps({"catalog":cat.model_dump()}))
lines=["package project10.authz_test","import rego.v1","import data.project10.authz"]
for n,(actor,tool,args,expect) in enumerate(cases("matrix")):
    principal=next(x for x in directory.principals if x.client_id==actor)
    inp,_=PolicyInput.from_call("33333333-3333-4333-8333-333333333333",principal,tool,args)
    lines.append(f"test_matrix_{n:02d} if {{\n  d := authz.decision with input as {inp.model_dump_json()}\n  d.allow == {json.dumps(expect=='allow')}\n  d.revision == {json.dumps(cat.revision)}\n  d.request_id == {json.dumps(inp.request_id)}\n}}")
lines.extend(['test_unknown if { not authz.allow with input as {} }','test_forged_principal if { not authz.allow with input as {"principal": {"client_id":"p10-agent"}} }'])
(out/"authz_test.rego").write_text("\n\n".join(lines)+"\n")
(out/"system_authz_test.rego").write_text('''package system.authz_test
import rego.v1
import data.system.authz
test_exact if { authz.allow with input as {"identity":"CN=mcp-policy-client.p10-mcp.svc.cluster.local","method":"POST","path":["v1","data","project10","authz","decision"]} }
test_management_denied if { not authz.allow with input as {"identity":"CN=mcp-policy-client.p10-mcp.svc.cluster.local","method":"PUT","path":["v1","policies","evil"]} }
test_other_identity_denied if { not authz.allow with input as {"identity":"CN=other","method":"POST","path":["v1","data","project10","authz","decision"]} }
''')
print("37 explicit Rego tests written; execute opa test on reviewed OPA.")
