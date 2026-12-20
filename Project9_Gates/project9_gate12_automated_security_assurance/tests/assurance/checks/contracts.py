"""Cross-phase identity and evidence contracts, independently of the model."""
from pathlib import Path
from collections import Counter
from uuid import UUID
import sys,json
ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/"gates/gate11-security-intelligence"))
import common11 as c
from reporting import digest, sha, HEX, read_bounded
from gate11.store import verify_snapshot
from gate11.schemas import Observation,timestamp
from gate11.correlate import correlate

v11=c.module("gate11_validator_gate12",ROOT/"gates/gate11-security-intelligence/validate.py")
def source_fingerprint():
    paths=set()
    for glob in ("gates/*/*.py","apps/**/*.py","apps/**/Dockerfile*","apps/**/*requirements*.txt","tests/**/*.py","tests/**/*.rego","tests/policy/*.json","policies/rego/**/*.rego","policies/data/**/*.json","policies/release/*.py","requirements/routes.json"):
        paths.update(p for p in ROOT.glob(glob) if p.is_file() and "__pycache__" not in p.parts)
    return digest({str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in sorted(paths)})

def config12(path,lab,confirmation):
    x=json.loads(read_bounded(path,8192))
    if set(x)!={"gate11_run_id","gate11_manifest_sha256","gate11_acceptance_ref","disposable_lab_review_ref","approved_isolated_lab"} or x["approved_isolated_lab"] is not True:
        raise ValueError("Explicit isolated disposable lab review required")
    for k in x.keys()-{"approved_isolated_lab"}:
        if not isinstance(x[k],str) or not x[k].strip() or x[k].startswith("REPLACE_"):raise ValueError("Complete reviewed Gate 12 configuration")
    if confirmation!=lab["lab_id"] or not c.RUN_RE.fullmatch(x["gate11_run_id"]) or not x["gate11_run_id"].startswith("gate11-"+lab["lab_id"]+"-") or not HEX.fullmatch(x["gate11_manifest_sha256"]):
        raise ValueError("Lab confirmation or Gate 11 evidence reference invalid")
    return x

def historic_snapshot(raw,config,m):
    # Historical data is not expected to be fresh today. Recompute evidence and
    # findings at its own generation time; fresh live reads use Gate 11 validator.
    p=verify_snapshot(raw)
    if p["schema_version"]!="1" or p["config_sha256"]!=c.event_digest(config.model_dump(mode="json")) or p["revision"]!=config.approved_revision or p["health"]!="healthy" or p["error"] is not None or p["store_id"]!=m["store_id"] or p["event_count"]!=m["event_count"] or p["event_count"]!=len(p["events"]) or not 0<=p["event_count"]<=2000:
        raise ValueError("Historical snapshot does not match accepted store/config")
    generated=timestamp(p["generated_at"])
    if not 0<=(generated-timestamp(p["last_success"])).total_seconds()<=60 or (generated-timestamp(m["timestamp"])).total_seconds()>60:
        raise ValueError("Snapshot time inconsistent with prior evidence")
    rows=[];seen=set();allowed={t.uid:t.role for t in config.targets}
    for row in p["events"]:
        if set(row)!={"observation","sha256"}:raise ValueError("Invalid historical record")
        e=Observation.model_validate(row["observation"],strict=True)
        key=(e.origin,e.event_id)
        if e.hash!=row["sha256"] or key in seen or e.origin=="synthetic":raise ValueError("Historical digest/origin mismatch")
        seen.add(key)
        if e.origin=="live" and (e.source_ref not in allowed or timestamp(e.observed_at)<timestamp(config.live_since) or (allowed[e.source_ref]=="pep")!=(e.payload.kind=="pep") or e.payload.kind=="receipt" and e.payload.event.resource!=allowed[e.source_ref]):
            raise ValueError("Historical source mismatch")
        rows.append(e)
    if {e.event_id:e.hash for e in rows if e.origin=="accepted"}!={e.event_id:e.hash for e in config.accepted} or p["findings"]!=correlate(rows,config.approved_revision,p["generated_at"]):
        raise ValueError("Historical derivation mismatch")
    return p,rows

def preserved(old,new):
    if old["store_id"]!=new["store_id"] or old["config_sha256"]!=new["config_sha256"]:return False
    def index(p):
        return {(r["observation"]["origin"],r["observation"]["event_id"]):r["sha256"] for r in p["events"]}
    a=index(old);b=index(new)
    return all(b.get(k)==h for k,h in a.items())

def expected_edge(cases,rows):
    if len(rows)!=len(cases):return False
    seen=set()
    for x,r in zip(cases,rows):
        name,principal,resource,operation,_,_,_,status,app=x
        if (r.get("case_id"),r.get("principal"),r.get("resource"),r.get("operation"),r.get("status"))!=(name,principal,resource,operation,status):
            return False
        if bool(r.get("trace_id"))!=app or bool(r.get("backend_event_id"))!=(status==200):return False
        if app:
            try:
                t=r["trace_id"]
                if str(UUID(t))!=t or t in seen:return False
            except (KeyError,TypeError,ValueError):return False
            seen.add(t)
            ids=r.get("pep_event_ids")
            if not isinstance(ids,list) or len(ids)!=(2 if status==200 else 1) or len(ids)!=len(set(ids)):return False
    return True

def verify_trace(p,events,rows):
    groups={}
    for e in events:
        if e.origin=="live":groups.setdefault(e.trace,[]).append(e)
    seen=set()
    for r in rows:
        trace=r.get("trace_id")
        if trace is None:
            if r.get("backend_event_id") or r.get("pep_event_ids"):return False
            continue
        if trace in seen:return False
        seen.add(trace)
        ids=set(r["pep_event_ids"])|({r["backend_event_id"]} if r["backend_event_id"] else set())
        if {e.event_id for e in groups.get(trace,[])}!=ids:return False
        findings=[f for f in p["findings"] if f["origin"]=="live" and f["trace_id"]==trace]
        code={200:"authorized_execution",403:"authorization_denied"}.get(r["status"],"request_rejected")
        if len(findings)!=1 or findings[0]["code"]!=code or set(findings[0]["evidence_ids"])!=ids:return False
    return True

def status_counts(rows):
    return {str(k):v for k,v in sorted(Counter(r["status"] for r in rows).items())}
