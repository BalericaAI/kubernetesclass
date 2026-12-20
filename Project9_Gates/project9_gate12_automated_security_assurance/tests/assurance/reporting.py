"""Write and verify bounded assurance evidence; a hash is not a signature."""
from pathlib import Path
import hashlib, json, re, xml.etree.ElementTree as ET
from datetime import datetime, timezone
from uuid import uuid4
from schemas import Check, REQUIRED, SPEC, overall, INVARIANTS, planned_static

FILES={"run-metadata.json","gate-results.json","gate-report.md","junit.xml","sanitized-events.jsonl","observer-snapshot.json"}
HEX=re.compile(r"[a-f0-9]{64}")
RUN=re.compile(r"gate12-[a-z0-9][a-z0-9-]{0,62}-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}")
def sha(raw): return hashlib.sha256(raw).hexdigest()
def canonical(obj): return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)
def digest(obj): return sha(canonical(obj).encode())
def read_bounded(path,limit=16*1024*1024):
    if path.is_symlink() or not path.is_file() or path.stat().st_size>limit:
        raise ValueError("Missing, symlinked or oversized evidence")
    return path.read_bytes()
def run_id(lab):
    return f"gate12-{lab}-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{uuid4().hex[:8]}"

def write_report(root,lab,phase,checks,meta,rows,snapshot):
    # Missing mandatory checks are represented explicitly, never dropped.
    seen={x.check_id for x in checks}
    for ident in REQUIRED[phase]:
        if ident not in seen:
            title,invariants=SPEC[ident]
            checks.append(Check(check_id=ident,title=title,invariants=invariants,status="INCONCLUSIVE",detail="Not reached; prerequisite or earlier check failed",samples_planned=planned_static(phase,ident)))
    order={x:i for i,x in enumerate(REQUIRED[phase])}
    checks.sort(key=lambda c:order.get(c.check_id,999))
    status=overall(phase,checks)
    name=run_id(lab)
    if not RUN.fullmatch(name):raise ValueError("Invalid run ID")
    out=root/name;out.mkdir(parents=True,exist_ok=False)
    meta={**meta,"run_id":name,"gate":"12","jira_epic":"KONG-13","lab_id":lab,
          "phase":phase,"timestamp":datetime.now(timezone.utc).isoformat(),"manual_signoff_required":True}
    result={"status":status,"scope":"local-only" if phase=="offline" else phase,
            "project_ready_for_human_review":phase=="final" and status=="PASS",
            "manual_signoff_required":True,"checks":[dict(x.model_dump(),mandatory=True) for x in checks]}
    (out/"run-metadata.json").write_text(json.dumps(meta,indent=2)+"\n")
    (out/"gate-results.json").write_text(json.dumps(result,indent=2)+"\n")
    lines=[f"# Gate 12 — {phase}",f"Automated phase result: **{status}**",
           "Only a final PASS across the linked phases is eligible for instructor review. This is not a security certification.",
           "| ID | Invariants | Check | Status | Samples observed/planned | Detail |",
           "|---|---|---|---|---|---|"]
    for x in checks:
        lines.append(f"|{x.check_id}|{','.join(map(str,x.invariants))}|{x.title}|{x.status}|{x.samples_observed}/{x.samples_planned}|{x.detail.replace('|','/')}|")
    lines+=["","## Invariants (coverage across phases)"]+[f"{i}. {s}" for i,s in enumerate(INVARIANTS,1)]
    if "phase_totals" in meta:
        lines+=["","## Linked phase counts (not distinct test methods)",
                "| Phase | HTTP cases recorded | Matched receipts | Network cases recorded | Application traces |",
                "|---|---:|---:|---:|---:|"]
        for k,x in meta["phase_totals"].items():
            lines.append(f"|{k}|{x['edge_cases']}|{x['receipts']}|{x['network_cases']}|{x['app_traces']}|")
        lines+=["","Counts include only recorded cases, not all planned cases; a failed/inconclusive phase is not accepted proof."]
    lines+=["","## Scope","Offline tests are not live GKE proof. Historical Gate 08 outage is not a current induced outage. No AI advisory is required for security decisions. Probe creation and observer replacement are operator-approved actions outside the checker.",""]
    (out/"gate-report.md").write_text("\n".join(lines))
    suite=ET.Element("testsuite",name="gate12-"+phase,tests=str(len(checks)),failures=str(sum(c.status=="FAIL" for c in checks)),errors=str(sum(c.status=="INCONCLUSIVE" for c in checks)),skipped="0")
    for c in checks:
        t=ET.SubElement(suite,"testcase",name=c.check_id,classname="project9.assurance")
        if c.status!="PASS": ET.SubElement(t,"failure" if c.status=="FAIL" else "error",message=c.detail)
    ET.ElementTree(suite).write(out/"junit.xml",encoding="utf-8",xml_declaration=True)
    (out/"sanitized-events.jsonl").write_text("".join(canonical(r)+"\n" for r in rows))
    (out/"observer-snapshot.json").write_text((snapshot or "{}")+"\n")
    (out/"sha256-manifest.txt").write_text("".join(f"{sha((out/f).read_bytes())}  {f}\n" for f in sorted(FILES)))
    return out,status,sha((out/"sha256-manifest.txt").read_bytes())

def verify_run(root,name,manifest_digest,phase=None,require_pass=True):
    if not isinstance(name,str) or not RUN.fullmatch(name) or not isinstance(manifest_digest,str) or not HEX.fullmatch(manifest_digest):
        raise ValueError("Invalid run ID or independently reviewed manifest digest")
    base=root/name
    if base.is_symlink() or not base.is_dir():raise ValueError("Invalid evidence directory")
    raw=read_bounded(base/"sha256-manifest.txt",8192)
    if sha(raw)!=manifest_digest:raise ValueError("Manifest digest does not match trusted reference")
    entries={}
    for line in raw.decode().splitlines():
        h,sep,n=line.partition("  ")
        if not sep or n not in FILES or n in entries or not HEX.fullmatch(h):raise ValueError("Unexpected manifest entry")
        entries[n]=h
    if set(entries)!=FILES or set(x.name for x in base.iterdir())!=FILES|{"sha256-manifest.txt"}:raise ValueError("Unexpected or missing evidence files")
    if any(sha(read_bounded(base/n))!=h for n,h in entries.items()):raise ValueError("Evidence digest mismatch")
    m=json.loads(read_bounded(base/"run-metadata.json"));r=json.loads(read_bounded(base/"gate-results.json"))
    p=m["phase"]
    if m["run_id"]!=name or not name.startswith("gate12-"+m["lab_id"]+"-") or m["gate"]!="12" or p not in REQUIRED or (phase and p!=phase) or m["manual_signoff_required"] is not True:raise ValueError("Evidence scope mismatch")
    checks=[]
    for x in r["checks"]:
        if x.get("mandatory") is not True:raise ValueError("Unexpected nonmandatory check")
        c=Check.model_validate({k:v for k,v in x.items() if k!="mandatory"},strict=True)
        if c.check_id not in SPEC or (c.title,c.invariants)!=SPEC[c.check_id]:raise ValueError("Check contract mismatch")
        checks.append(c)
    status=overall(p,checks)
    if r["scope"]!=("local-only" if p=="offline" else p) or r["status"]!=status or r["manual_signoff_required"] is not True or r["project_ready_for_human_review"]!=(p=="final" and status=="PASS") or (require_pass and status!="PASS"):
        raise ValueError("Required phase did not pass")
    return m,r,base
