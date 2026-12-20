"""Reconstruct a trace from a validated local snapshot; no actions or remote calls."""
import argparse,json,sys
from pathlib import Path
from uuid import UUID
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"apps/intelligence"));sys.path.insert(0,str(ROOT/"apps/pep"))
from gate11.schemas import Observation
from gate11.store import verify_snapshot
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--snapshot",type=Path,required=True);p.add_argument("--trace",required=True);a=p.parse_args()
    try:
        if str(UUID(a.trace))!=a.trace:raise ValueError("Canonical trace ID required")
        data=verify_snapshot(a.snapshot.read_text());matches=[]
        for r in data["events"]:
            e=Observation.model_validate(r["observation"],strict=True)
            if r["sha256"]!=e.hash:raise ValueError("Event digest mismatch")
            if e.trace==a.trace:matches.append(r)
        out={"trace_id":a.trace,"observations":sorted(matches,key=lambda r:r["observation"]["observed_at"]),"findings":[f for f in data["findings"] if f["trace_id"]==a.trace],"note":"Absence may indicate incomplete collection. Origins are not interchangeable."}
        print(json.dumps(out,indent=2));return 0 if matches else 2
    except (ValueError,TypeError,KeyError,OSError):print("Snapshot or trace invalid",file=sys.stderr);return 2
if __name__=="__main__":sys.exit(main())
