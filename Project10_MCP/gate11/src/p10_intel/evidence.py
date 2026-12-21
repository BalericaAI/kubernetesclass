"""Verify Gate10 report bytes, predecessor linkage and specific assertions; project only numeric facts."""
from pathlib import Path
import hashlib,json,re
from .contracts import Evidence,Fact,SIGNALS,digest
MAX_BYTES=2_000_000
EXPECTED_REASONS=[
"explicit_grant","unapproved_peer","unapproved_peer","unapproved_peer","invalid_edge_certificate",
"invalid_forwarding","invalid_forwarding","invalid_forwarding","certificate_revoked",
"revocation_status_unavailable","revocation_status_unavailable","revocation_status_unavailable",
"missing_token","malformed_token","expired_token","wrong_audience","certificate_token_mismatch","algorithm_or_header",
"default_deny","default_deny","default_deny","invalid_arguments","invalid_arguments","invalid_arguments",
"pdp_invalid_response","pdp_invalid_response","pdp_invalid_response","pdp_unavailable","explicit_grant"]
def require(value,msg):
    if not value:raise ValueError(msg)
def read(path):
    p=Path(path)
    require(p.is_file() and p.stat().st_size<=MAX_BYTES,"Missing/oversized evidence")
    return p.read_bytes()
def sha(path):return hashlib.sha256(read(path)).hexdigest()
def checked_report(path,gate,config=None):
    p=Path(path);raw=read(p);h=hashlib.sha256(raw).hexdigest()
    require(read(p.with_suffix(p.suffix+".sha256")).decode().split()==[h,p.name],"Report hash mismatch")
    d=json.loads(raw)
    require((d.get("project"),d.get("gate"),d.get("phase"),d.get("status"))==("Project10",gate,"live","PASS"),"Accepted live predecessor required")
    require(isinstance(d.get("checks"),list) and d["checks"] and all(c.get("status")=="PASS" for c in d["checks"]),"Failed predecessor check")
    if config is not None:require(d.get("config_sha256")==sha(config),"Config hash mismatch")
    return h,d
def facts(values):
    return [Fact(id=f"E{SIGNALS.index(k)+1:02d}",signal=k,count=v,scope="fixture" if k.startswith("fixture_") else "live_assessment" if k.startswith("live_") else "residual" if k=="unverified_threats" else "synthetic_incident") for k,v in values.items()]
def synthetic():
    values={"tls_rejections":9,"oauth_rejections":12,"policy_denials":4,"pdp_unavailable":2,"unexpected_dispatch":1}
    return Evidence(source="synthetic_incident",source_sha256=digest(values),source_verdict="TEST_ONLY",facts=facts(values))
def live_packet(g10,g10config,g9,g9config,register):
    h10,d=checked_report(g10,"10",g10config);h9,prior=checked_report(g9,"09",g9config)
    rsha=sha(register);r=json.loads(read(register))
    require(d.get("threat_register_sha256")==rsha and len(r)==15 and {x["id"] for x in r}=={f"T{i:02}" for i in range(1,16)},"Threat register drift")
    f=d["facts"];require(d.get("gate09_evidence_sha256")==f["gate09_evidence_sha256"]==h9,"Broken Gate09 linkage")
    require(f["policy_revision"]==prior["facts"]["policy_revision"],"Policy drift")
    require(set(f["fresh_live_controls"])=={"LIVE-TLS-SDK","LIVE-OAUTH","LIVE-CNI","LIVE-EXPOSURE","LIVE-RECEIPTS"},"Incomplete live coverage")
    rows=d["fixture_cases"];require(len(rows)==29,"Fixture coverage")
    byid={x["id"]:x for x in rows}
    required_events={"policy_dispatch","policy_receipt","tool_dispatch","backend_operation"}
    for i,reason in enumerate(EXPECTED_REASONS,1):
        row=byid[f"F{i:02}"];expected=1 if i in (1,29) else 0
        require(row["status"]=="PASS" and row["expected_reason"]==row["observed_reason"]==reason and type(row["backend_calls"]) is int and row["backend_calls"]==expected,"Fixture mismatch")
        require(all(row["events"].count(x)==expected for x in required_events),"Fixture dispatch mismatch")
    require(any(c["check"]=="live-correlation" for c in d["checks"]),"Missing live correlation")
    results=f["results"];require(len(results)==2 and {x["actor"] for x in results}=={"falcon","lindworm"},"Actor mismatch")
    for field,count,pattern in (("gateway_request_ids",6,r"[a-f0-9]{32}"),("decision_ids",4,r"[a-f0-9-]{36}"),("receipt_ids",2,r"[a-f0-9-]{36}")):
        all_ids=[v for x in results for v in x[field]]
        require(all(len(x[field])==count for x in results) and len(set(all_ids))==2*count and all(re.fullmatch(pattern,v) for v in all_ids),"Missing/duplicate observation IDs")
    require(all(type(x["tcp_observations"]) is int and x["tcp_observations"]==16 for x in results),"Missing TCP observations")
    require(all(type(x["deferred"]) is bool for x in r),"Invalid residual catalog")
    values={"fixture_pass":29,"fixture_denials":27,"fixture_dispatches":2,"live_gateway_requests":12,
      "live_policy_decisions":8,"live_receipts":4,"live_tcp_observations":32,"live_denied_dispatches":0,"unverified_threats":sum(x["deferred"] for x in r),
      "fixture_edge_denials":11,"fixture_crl_denials":4,"fixture_oauth_denials":6,"fixture_policy_denials":10}
    return Evidence(source="gate10_live_assessment",source_sha256=h10,gate09_sha256=h9,gate10_config_sha256=sha(g10config),threat_register_sha256=rsha,source_verdict="PASS",facts=facts(values))
