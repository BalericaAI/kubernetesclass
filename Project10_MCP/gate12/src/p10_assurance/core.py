"""Pure evidence contracts. SHA-256 is a consistency check, not a signature."""
from datetime import datetime, timezone, timedelta
from pathlib import Path
import hashlib, json, re
from collections import Counter

class Failed(ValueError): pass
class Unknown(RuntimeError): pass

def require(condition, message):
    if not condition: raise Failed(message)

def now(): return datetime.now(timezone.utc)
def instant(s):
    try:
        t=datetime.fromisoformat(s.replace("Z","+00:00"))
        require(t.tzinfo is not None,"Timestamp has no timezone")
        return t
    except (AttributeError,ValueError,TypeError): raise Failed("Invalid timestamp") from None

def raw(p):
    p=Path(p)
    if not p.is_file(): raise Unknown("Required file unavailable")
    require(p.stat().st_size <= 8_000_000,"Oversized evidence")
    return p.read_bytes()

def sha(p): return hashlib.sha256(raw(p)).hexdigest()
def digest(obj): return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()
def parse(data):
    def unique(pairs):
        d={}
        for k,v in pairs:
            require(k not in d,"Duplicate JSON key")
            d[k]=v
        return d
    try: return json.loads(data, object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(Failed("Non-finite JSON number")))
    except (ValueError,UnicodeError): raise Failed("Invalid JSON") from None

def read(p): return parse(raw(p))
def side(p): return Path(str(p)+".sha256")
def verified(p):
    p=Path(p);data=raw(p);h=hashlib.sha256(data).hexdigest()
    require(raw(side(p)).decode("ascii").split()==[h,p.name],"Evidence hash or filename mismatch")
    return h,parse(data)
def write(p,obj):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True)
    require(not p.exists() and not side(p).exists(),"Evidence is append-only; use a new run")
    with p.open("x",encoding="utf8") as f: json.dump(obj,f,indent=2,sort_keys=True,allow_nan=False);f.write("\n")
    with side(p).open("x",encoding="ascii") as f:f.write(sha(p)+"  "+p.name+"\n")
    return sha(p)
def result(checks):
    if any(c["status"]=="FAIL" for c in checks):return "FAIL"
    return "PASS" if checks and all(c["status"]=="PASS" for c in checks) else "INCONCLUSIVE"
def check(checks,id,scope,fn):
    try:
        detail=fn()
        checks.append({"id":id,"scope":scope,"status":"PASS","detail":detail})
    except Failed as e:checks.append({"id":id,"scope":scope,"status":"FAIL","detail":str(e)})
    except Exception as e:checks.append({"id":id,"scope":scope,"status":"INCONCLUSIVE","detail":type(e).__name__+"; inspect local sources"})
def outcome_checks(d,gate,phase,required=()):
    require(isinstance(d,dict) and (d.get("project"),d.get("gate"),d.get("phase"))==("Project10",gate,phase),"Wrong project/gate/phase")
    if d.get("status")=="INCONCLUSIVE":raise Unknown("Source validator inconclusive")
    require(d.get("status")=="PASS","Source validator did not pass")
    rows=d.get("checks")
    require(isinstance(rows,list) and rows and all(isinstance(c,dict) and c.get("status")=="PASS" and isinstance(c.get("check"),str) for c in rows),"Source check inventory incomplete/nonpassing")
    require(set(required)<={c["check"] for c in rows},"Required source checks missing")
    instant(d["timestamp"])
    return d
MARKERS={
 "01":("approved-context","network-policy-enforcement-configured","negative-test-sequencing"),
 "02":("cross-service-trace-correlation","negative-test-sequence"),
 "03":("bao-health-version","audit-device"),
 "04":("cross-service-trace-correlation","nginx-runtime-config"),
 "05":("cross-hop-correlation","nginx-runtime"),
 "06":("oauth-cross-hop-correlation","runtime-versions"),
 "07":("policy-cross-hop-correlation","pdp-api-boundary","sequence"),
 "08":("rotation-issuer-handshake-evidence","runtime"),
 "09":("gateway-runtime-guards","endpoints-stable","rbac-effective-agent-and-serviceaccount-denials","project-wif-binding","admission-valid-pod","admission-reject-privileged","admission-reject-limit","quota-valid-service","quota-reject-nodeport"),
 "10":("live-correlation","traceability"),
 "11":("evidence-lineage-isolated-inference-profile","vertex-specialists-checkpoint-review"),
}
MATRIX={"gateway","mcp","pki","identity","opa","falcon","lindworm","agent","vertex","untrusted"}
ROLES={"certificate","gateway","mcp","risk","remediation"}

def paths(root,i):
    g=f"gate{i:02}";return root/g/"config"/f"{g}.local.json",root/g/"evidence/live.json"
def lineage(root,n):
    out={};prev=None;last=None
    for i in range(1,n+1):
        g=f"{i:02}";c,p=paths(Path(root),i);h,d=verified(p)
        outcome_checks(d,g,"live",MARKERS[g])
        require(d.get("config_sha256")==sha(c),"Source configuration hash mismatch")
        if prev:require(d.get(f"gate{i-1:02}_evidence_sha256")==prev,"Broken predecessor link")
        t=instant(d["timestamp"]);require(t<=now()+timedelta(seconds=60) and (last is None or t>=last),"Source timestamps out of order")
        last=t;prev=h;out[g]={"sha256":h,"config_sha256":sha(c),"report":d}
    if n>=8:
        f=out["08"]["report"]["facts"]
        require(f.get("distinct_public_keys")==9 and f.get("consecutive_spki_changes_per_identity")==3 and len(f.get("generations",[]))==9 and len({x["spki_sha256"] for x in f["generations"]})==9,"Gate08 rekey evidence incomplete")
        require({"certificate_revoked","revocation_status_unavailable"}<={x.get("reason") for x in f["denials"]},"Gate08 fault evidence incomplete")
        require(len(f.get("allowed_receipts",[]))==12 and f.get("policy_calls")==21,"Gate08 dispatch evidence incomplete")
    if n>=9:
        f=out["09"]["report"]["facts"]
        require(set(f["network_matrix"])==MATRIX and {f"matrix-{x}" for x in MATRIX}<={c["check"] for c in out["09"]["report"]["checks"]},"Gate09 matrix incomplete")
        counts=f["rbac"]["counts"]
        require(type(counts.get("PASS")) is int and counts["PASS"]>0 and counts.get("FAIL")==counts.get("INCONCLUSIVE")==0 and f["rbac"]["exceptions"]==[],"Gate09 RBAC incomplete")
    if n>=10:gateway_report(out["10"]["report"])
    if n>=11:intel_report(out["11"]["report"],out["10"]["sha256"])
    return out

def fixture_report(d):
    outcome_checks(d,"10",d["phase"],("traceability",))
    rows=d["fixture_cases"];require(len(rows)==29 and {x["id"] for x in rows}=={f"F{i:02}" for i in range(1,30)},"Fixture inventory incomplete")
    require(all(x["status"]=="PASS" and x["expected_reason"]==x["observed_reason"] and type(x["backend_calls"]) is int and x["backend_calls"]==int(x["id"] in {"F01","F29"}) for x in rows),"Fixture negative dispatch or failed case")
    return "29 fixture cases, 27 zero-dispatch negatives, 2 positive"

def gateway_report(d):
    outcome_checks(d,"10","live",MARKERS["10"]);fixture_report(d)
    f=d["facts"];rows=f["results"]
    require(len(rows)==2 and {r["actor"] for r in rows}=={"falcon","lindworm"},"Both actors required")
    for key,n in (("gateway_request_ids",6),("decision_ids",4),("receipt_ids",2)):
        ids=[x for row in rows for x in row[key]]
        require(all(len(row[key])==n for row in rows) and len(set(ids))==2*n,"Missing or duplicate cross-hop IDs")
    require(all(r["tcp_observations"]==16 for r in rows),"TCP observation inventory")
    require(set(f["fresh_live_controls"])=={"LIVE-TLS-SDK","LIVE-OAUTH","LIVE-CNI","LIVE-EXPOSURE","LIVE-RECEIPTS"},"Live control inventory incomplete")
    return "12 gateway traces, 8 policy decisions, 4 receipts, 32 TCP observations"

def intel_report(d,source):
    outcome_checks(d,"11","live",MARKERS["11"]);f=d["facts"];a=d["analysis"]
    require(d["gate10_evidence_sha256"]==f["gate10_evidence_sha256"]==a["evidence_sha256"]==source,"Gate11 source mismatch")
    require(f["provider"]==a["provider"]=="vertex" and a["source"]=="gate10_live_assessment" and a["source_verdict"]=="PASS","Wrong inference source/provider")
    require(f["review"]=="acknowledged" and a["status"]=="ACKNOWLEDGED" and f["execution_authorized"] is a["execution_authorized"] is False,"Unsafe or unreviewed result")
    require(f["provider_attempts"]==a["provider_attempts"]==5 and len(a["assessments"])==5 and {v["role"] for v in a["assessments"]}==ROLES and all(v["status"]=="ok" for v in a["assessments"]),"Specialist inventory incomplete")
    return "Five Vertex specialists, acknowledged; no execution permission"

def binding(chain):
    return {k:{"report":v["sha256"],"config":v["config_sha256"]} for k,v in chain.items()}
def code_digest(root):
    root=Path(root).resolve();items={}
    for i in range(1,13):
        base=root/f"gate{i:02}"
        for sub in ("scripts","src","tests"):
            for p in sorted((base/sub).rglob("*.py")):
                require(not p.is_symlink(),"Symlink in validator source")
                items[str(p.relative_to(root))]=sha(p)
        for p in sorted(base.glob("requirements*")):
            if p.is_file():items[str(p.relative_to(root))]=sha(p)
    p=root/"gate10/config/threats.json";items[str(p.relative_to(root))]=sha(p)
    require(len(items)>20,"Incomplete project checkout")
    return digest(items)

def equivalent(a,b,gate):
    require(a["config_sha256"]==b["config_sha256"] and a["facts"]==b["facts"],"Replay facts differ from original")
    require(Counter(c["check"] for c in a["checks"])==Counter(c["check"] for c in b["checks"]),"Replay check inventory differs")
    if gate=="10":
        clean=lambda d:[{k:v for k,v in row.items() if k!="request_id"} for row in d["fixture_cases"]]
        require(clean(a)==clean(b),"Fixture inventory differs")
    if gate=="11":require(a["analysis"]==b["analysis"],"Analysis or review changed")

def verify_window(session, jobs, report_time, capture_time, lower=None):
    start=instant(session["started_at"]);end=instant(capture_time)
    require(start<=end<=start+timedelta(hours=2),"Acceptance window exceeded")
    floor=instant(lower) if lower else start
    require(jobs and len({x["uid"] for x in jobs})==len(jobs),"Missing or duplicate job UID")
    for j in jobs:
        require(floor<=instant(j["start"])<=instant(j["end"])<=instant(report_time)<=end,"Stale, unordered or future job/report")
def stage_link(s,gate,session,chain,stage_hash,receipt):
    require(s.get("phase")=="live" and s.get("gate")==gate and s.get("status")=="PASS" and s.get("session_id")==session["id"],"Invalid or non-live stage receipt")
    require(s.get("checks")==[{"id":"independent-live-replay","scope":"fresh_live","status":"PASS","detail":"Independent validator PASS; fresh owned jobs, identical facts, stable operational snapshot"}],"Incomplete stage check")
    require(s["source_binding"]==binding(chain) and s["code_sha256"]==session["code_sha256"],"Stage lineage/code changed")
    require(s["replay_sha256"]==stage_hash,"Replay bytes changed")
    require(s["cluster_uid"]==session["cluster_uid"],"Cluster changed")
    require(s["prior_stage_sha256"]==receipt,"Stage predecessor changed")
    require(s["snapshot_sha256"] and len(s["snapshot_sha256"])==64,"Snapshot missing")
    require(s.get("exit_code")==0,"Independent validator unsuccessful")
    verify_window(session,s["jobs"],chain[gate]["report"]["timestamp"],s["captured_at"],s.get("lower_bound"))
    return s
