from .core import *
import html
from xml.etree.ElementTree import Element,SubElement,tostring
RESIDUALS=("R01 — earlier live controls are historical, not continuously monitored",
"R02 — SHA256 and local receipts are not signed or tamper-proof audit records",
"R03 — no production availability/HA, universal authorization, or inherited IAM certification",
"R04 — no live model adversarial testing, RAG, supply-chain or volumetric DDoS assurance",
"R05 — AWS/EKS/Bedrock parity is NOT_TESTED; no automated remediation or notifications")
def payload(phase,checks,code,**fields):
    return {"project":"Project10","gate":"12","phase":phase,"status":result(checks),"timestamp":now().isoformat(),"code_sha256":code,
            "checks":checks,"counts":{s:sum(c["status"]==s for c in checks) for s in ("PASS","FAIL","INCONCLUSIVE")},
            "aws":"NOT_TESTED","human_signoff":"PENDING","residuals":list(RESIDUALS),**fields}
def new_text(path,text):
    with path.open('x',encoding='utf-8') as f:f.write(text)
def presentation(path,d):
    p=Path(path);title="Gate 12 — "+d["phase"].upper()+" — "+d["status"]
    rows=["# "+title,"","Human sign-off: "+d["human_signoff"]+" | AWS: "+d["aws"],"",
          "| Check | Scope | Status | Evidence |","|---|---|---|---|"]
    for c in d["checks"]:rows.append("| "+" | ".join(str(c[k]).replace("|","/").replace("\n"," ") for k in ("id","scope","status","detail"))+" |")
    rows+=["","## Residual risks",*["- "+x for x in d["residuals"]],"","PASS is bounded to the recorded evidence window; no compliance certification."]
    new_text(p.with_suffix(".md"),"\n".join(rows)+"\n")
    suite=Element("testsuite",name="gate12-"+d["phase"],tests=str(len(d["checks"])),failures=str(d["counts"]["FAIL"]),errors=str(d["counts"]["INCONCLUSIVE"]))
    for c in d["checks"]:
        case=SubElement(suite,"testcase",name=c["id"],classname=c["scope"])
        if c["status"]!="PASS":SubElement(case,"failure" if c["status"]=="FAIL" else "error",message=c["status"]).text=str(c["detail"])
    new_text(p.with_suffix(".xml"),tostring(suite,encoding="unicode")+"\n")
    esc=lambda x:html.escape(str(x),quote=True)
    tr="".join("<tr>"+ "".join("<td>"+esc(c[k])+"</td>" for k in ("id","scope","status","detail"))+"</tr>" for c in d["checks"])
    new_text(p.with_suffix(".html"),'<!doctype html><meta charset="utf-8"><title>Gate 12 assurance</title><style>body{font:16px system-ui;margin:3rem;max-width:1000px;color:#18344a}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccd7df;padding:10px;text-align:left}th{background:#e6eef5}small{color:#52667a}</style><h1>'+esc(title)+'</h1><p>Human sign-off: '+esc(d["human_signoff"])+' · AWS: NOT_TESTED</p><table><thead><tr><th>Check</th><th>Scope</th><th>Status</th><th>Evidence</th></tr></thead><tbody>'+tr+'</tbody></table><h2>Residual risks</h2><ul>'+''.join('<li>'+esc(x)+'</li>' for x in d["residuals"])+'</ul><small>Bounded assessment, not continuous monitoring or certification.</small>')
