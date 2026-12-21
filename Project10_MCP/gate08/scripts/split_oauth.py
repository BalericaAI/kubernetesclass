"""Emit only each workload's own secret, to an authorized private path."""
import argparse,json,os
from pathlib import Path
from rotation_contracts import ACTORS,require
if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("clients",type=Path);parser.add_argument("enrollment",type=Path);args=parser.parse_args()
    p=args.enrollment;require(p.is_dir(),"Existing private enrollment directory")
    creds=json.loads(args.clients.read_bytes())
    for actor,(client,_,_) in ACTORS.items():
        value=creds[client];require(isinstance(value,str) and len(value)>=32,"Client secret")
        fd=os.open(p/(actor+"-oauth.secret"),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as f:f.write(value)
