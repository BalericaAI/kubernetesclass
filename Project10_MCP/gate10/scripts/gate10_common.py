"""Gate09 exact source reconstruction plus forward-only bounded certificate refresh."""
import argparse, copy, json, sys
from pathlib import Path
from types import SimpleNamespace
HERE=Path(__file__).resolve().parents[1];BASE=HERE.parent
sys.path.insert(0,str(BASE/"gate09/scripts"))
import gate09_common as g9
from gate09_common import *
HERE=Path(__file__).resolve().parents[1];BASE=HERE.parent
from rotation_contracts import digest_spki, ACTORS
from validate_gate09 import one,audit_job,valid_id,valid_uuid,records,at
from oauth_contracts import Directory
def options(p):
    g9.args(p)
    p.add_argument("--gate09-report",default=str(BASE/"gate09/evidence/live.json"))
    p.add_argument("--gate10-config",required=True)
    p.add_argument("--new-leaves",required=True)
def rename(obj):
    d=copy.deepcopy(obj)
    if d["kind"]=="ConfigMap":
        d["metadata"]["name"]=d["metadata"]["name"].replace("p10-gate09-","p10-gate10-")
        d["metadata"]["labels"]["managed-by"]="gate10"
    if d["kind"]=="Deployment":
        for v in d["spec"]["template"]["spec"]["volumes"]:
            for typ,key in (("configMap","name"),("secret","secretName")):
                if typ in v and v[typ][key].startswith("p10-gate09-"):
                    v[typ][key]=v[typ][key].replace("p10-gate09-","p10-gate10-")
    return d
def old_cm(x):return x["kind"]=="ConfigMap" and x["metadata"]["name"].startswith("p10-gate08-")
def state(a,checks):
    g1,g2,cfg,facts,old,per,op,active,_,directory=g9.load(a,checks)
    h9,r9=g3c.previous_report(a.gate09_report,"09",a.config)
    require(r9["gate08_evidence_sha256"]==facts["gate08_evidence_sha256"],"Broken Gate09 chain")
    for k in ("policy_revision","infrastructure_leaf_fingerprints"):
        require(r9["facts"][k]==facts[k],"Gate09 evidence "+k)
    require(set(r9["facts"]["network_matrix"])==set(g9.SOURCES) and r9["facts"].get("rbac") and r9["facts"].get("gateway_hardening"),"Gate09 coverage evidence")
    prior=[x for x in active if not old_cm(x)]
    next_args=copy.copy(a);next_args.fresh_leaves=a.new_leaves
    _,_,_,_,fresh,_,_,_,upgrade,_=g9.load(next_args,checks)
    require(not {digest_spki(fresh[k]) for k in ACTIVE_SECRETS}&{digest_spki(c) for c in old.values()},"Refresh reused prior key")
    refresh={k:[rename(x) for x in v] for k,v in upgrade.items() if k!="01-policies.json"}
    replacements=[x for k,v in refresh.items() if k!="00-config.json" for x in v]
    post=[x for x in prior if not(x["kind"]=="Deployment" and any(x["metadata"]["name"]==d["metadata"]["name"] for d in replacements))]
    post += refresh["00-config.json"]+replacements
    run_cfg=Settings.model_validate_json(Path(a.gate10_config).read_bytes())
    require(run_cfg.run_id!=cfg.run_id,"Unique Gate10 ID")
    return g1,g2,run_cfg,facts,fresh,per+g9.policy_sets(cfg,g1,facts),prior,post,refresh,directory,h9
def inspect(g1,checks,policies,expected,live):
    baseline(g1,checks,{"00-setup.json":policies},live=True)
    g9.verify_operational(g1,checks,expected,live)
    require(ok(checks),"Operational drift or missing evidence")
def lifetime(certs,seconds):
    require(all(certs[k].not_valid_before_utc<=now() and (certs[k].not_valid_after_utc-now()).total_seconds()>=seconds for k in ACTIVE_SECRETS),"Refresh lifetime insufficient")
def probes(cfg,g1,g2,snap,certs,directory,facts):
    grp=g9.groups(cfg,g1,g2,snap,certs,directory,facts)
    selected=[]
    for x in grp["00-config.json"]:
        if x["metadata"]["namespace"]==OBS:
            d=rename(x)
            if d["kind"]=="ServiceAccount":
                d["metadata"]["name"]="gate10-probe-sa";d["metadata"]["labels"]["managed-by"]="gate10"
            elif d["metadata"]["name"]=="p10-gate10-probe":
                d["data"]["live_probe.py"]=(HERE/"scripts/live_probe.py").read_text()
            selected.append(d)
    jobs=[]
    for actor in ("falcon","lindworm"):
        j=g9.job(cfg,g1,g2,"agent",snap,"rate")
        j["metadata"]["name"]=f"p10-gate10-{actor}-{cfg.run_id}";j["metadata"]["labels"]["managed-by"]="gate10"
        spec=j["spec"]["template"]["spec"];spec["serviceAccountName"]="gate10-probe-sa"
        for v in spec["volumes"]:
            if "configMap" in v:v["configMap"]["name"]=v["configMap"]["name"].replace("gate09","gate10")
            if "secret" in v:v["secret"]["secretName"]="p10-gate10-"+actor+"-enrollment"
        spec["containers"][0]["command"]=["python","/code/live_probe.py"]
        spec["containers"][0]["args"]=[actor,cfg.run_id,"threat"]
        jobs.append(j)
    return {"00-config.json":selected,"01-falcon.json":[jobs[0]],"02-lindworm.json":[jobs[1]]}
def fresh_names(g1,objects):
    for x in objects:
        m=x["metadata"];r=run(["kubectl","--context",g1.context,"-n",m["namespace"],"get",x["kind"].lower(),m["name"],"--ignore-not-found","-o","name"])
        require(r.returncode==0 and not r.stdout.strip(),"Expected fresh object name")
def correlate(rows,gw,mcp,backend,actor,principal,revision,snap,peer_hash):
    cert=one(rows,event="cert");spki=cert["spki_sha256"];serial=cert["serial"]
    require(len(spki)==64 and len(serial)>0,"Public cert facts")
    gids=set(); decisions=[]; receipts=[]
    def bind(t,status):
        gid=t["gateway_request_id"];require(valid_id(gid) and gid!="f"*32 and gid not in gids and valid_id(t["probe_id"]),"Trace ID");gids.add(gid)
        one(gw,event="gateway_request",request_id=gid,probe_id=t["probe_id"],status=status,upstream_status=str(status),client_verify="SUCCESS",client_serial=serial,tls_protocol="TLSv1.3",identity_allowed=1)
        one(mcp,event="edge_certificate_verified",gateway_request_id=gid,client_cert_sha256=cert["cert_sha256"],spki_sha256=spki,peer_sha256=peer_hash,client_identity=principal["san"])
        return gid
    other="falcon" if actor=="lindworm" else "lindworm"
    for phase in ("initial","recovery"):
        r=one(rows,event=phase,principal=principal)
        require([(t["kingdom"],t["expected"]) for t in r["traces"]]==[(actor,"allow"),(other,"deny")],"Unexpected SDK results")
        for t in r["traces"]:
            gid=bind(t,200)
            one(mcp,event="oauth_decision",gateway_request_id=gid,decision="allow",oauth_client=principal["client_id"],oauth_subject=principal["subject"])
            base={"gateway_request_id":gid,"policy_revision":revision,"tool":"get_kingdom_status","oauth_client":principal["client_id"],"oauth_subject":principal["subject"],"resource":{"kind":"kingdom","target":"status","kingdom":t["kingdom"]}}
            allow=t["expected"]=="allow"
            d=one(mcp,event="policy_decision",allow=allow,reason="explicit_grant" if allow else "default_deny",**base)
            did=d["decision_id"];require(valid_uuid(did) and did not in decisions,"Decision id");decisions.append(did)
            if allow:
                rid=t["receipt_id"];require(valid_uuid(rid) and rid not in receipts,"Receipt id");receipts.append(rid)
                one(mcp,event="policy_dispatch",decision_id=did,**base)
                one(mcp,event="policy_receipt",decision_id=did,receipt_id=rid,**base)
                one(mcp,event="tool_dispatch",request_id=rid,kingdom=actor,operation="get_kingdom_status")
                one(backend,event="backend_operation",request_id=rid,kingdom=actor,operation="get_kingdom_status",outcome="success",reason="simulated")
            else:
                require(t["decision_id"]==did and not any(x.get("gateway_request_id")==gid and x.get("event") in ("policy_dispatch","policy_receipt") for x in mcp),"Denied tool dispatched")
    for kind in ("missing","malformed"):
        t=one(rows,event="oauth_negative",kind=kind,status=401);gid=bind(t,401)
        one(mcp,event="oauth_decision",gateway_request_id=gid,decision="deny",status=401,reason=kind+"_token")
        require(not any(r.get("gateway_request_id")==gid and r["event"] in ("policy_decision","policy_dispatch","policy_receipt") for r in mcp),"OAuth denial reached policy")
    for rnd in (1,2):
        for target in ("gateway","mcp","falcon","lindworm"):
            for k in ("service","pod"):
                s=snap["targets"][target];row=one(rows,event="tcp",target=target,kind=k,round=rnd,ip=s[k+"_ip"],port=s[k+"_port"],result="connected" if target=="gateway" else "timeout")
                require(type(row["elapsed_ms"]) is int and (0 if target=="gateway" else 2300)<=row["elapsed_ms"]<=6000,"TCP timing")
    one(rows,event="complete",status="PASS")
    require(len(rows)==22,"Unexpected probe event inventory")
    return {"actor":actor,"certificate_spki":spki,"gateway_request_ids":sorted(gids),"decision_ids":decisions,"receipt_ids":receipts,"tcp_observations":16}
