"""Run in the pod or on the student workstation. Output only validated structured results."""
import argparse,json,os
from pathlib import Path
from .contracts import RunSpec
from .providers import provider_for
from .workflow import execute
from .evidence import read
def main():
    p=argparse.ArgumentParser();p.add_argument("--spec",required=True);p.add_argument("--state",required=True);p.add_argument("--action",choices=("start","resume","acknowledge","reject"),default="start");p.add_argument("--mock-mode",choices=("ok","offline","bad"),default="ok");a=p.parse_args()
    os.umask(0o077)
    try:
        spec=RunSpec.model_validate_json(read(a.spec));provider=provider_for(spec.provider,a.mock_mode)
        report=execute(spec,Path(a.state),provider,a.action)
        print(json.dumps({"event":"gate11_result","report":report.model_dump(mode="json")},separators=(",",":")),flush=True)
        return 0 if report.status in ("AWAITING_REVIEW","ACKNOWLEDGED","REJECTED") else 2
    except Exception as exc:
        print(json.dumps({"event":"gate11_error","error":type(exc).__name__}),flush=True)
        return 1
if __name__=="__main__":raise SystemExit(main())
