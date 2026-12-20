"""Local tests and tool pin. No cloud CLI or credentials are required."""
from pathlib import Path
import json, re, subprocess, sys, shutil
ROOT=Path(__file__).resolve().parents[3]
def unit_suite():
    p=subprocess.run([sys.executable,str(ROOT/"tests/assurance/local_suite.py")],cwd=ROOT,capture_output=True,text=True,timeout=360)
    marker=[line for line in p.stdout.splitlines() if line.startswith("G12_SUMMARY ")]
    if len(marker)!=1:raise ValueError("Local suite did not produce a complete result")
    x=json.loads(marker[0][len("G12_SUMMARY "):])
    if set(x)!={"planned","ran","failures","errors","skipped","expected_failures","unexpected_successes"} or any(type(v)!=int or v<0 for v in x.values()):raise ValueError("Invalid test summary")
    n=x["planned"];ran=x["ran"]
    if n==0 or ran>n or sum(x[k] for k in ("failures","errors","skipped","expected_failures","unexpected_successes"))>ran:raise ValueError("Invalid test totals")
    status="FAIL" if x["failures"] or x["errors"] or x["unexpected_successes"] else "INCONCLUSIVE" if ran!=n or x["skipped"] or x["expected_failures"] or p.returncode!=0 else "PASS"
    detail=f'{ran}/{n} tests ran; failures={x["failures"]}; errors={x["errors"]}; skipped={x["skipped"]}; expected failures={x["expected_failures"]}; unexpected successes={x["unexpected_successes"]}'
    return status,detail,n,ran,x

def opa_pin(cli,expected):
    if not re.fullmatch(r"1\.\d+\.\d+",expected or "") or not shutil.which(cli):return "INCONCLUSIVE","Approved exact stable OPA 1.x CLI pin required"
    p=subprocess.run([cli,"version"],capture_output=True,text=True,timeout=15)
    m=re.search(r"^Version:\s*(\S+)\s*$",p.stdout,re.M)
    if p.returncode!=0 or not m:return "INCONCLUSIVE","OPA CLI version unavailable"
    if m.group(1)!=expected:return "FAIL","Installed OPA version differs from approved pin"
    return "PASS","Approved exact OPA CLI version"
