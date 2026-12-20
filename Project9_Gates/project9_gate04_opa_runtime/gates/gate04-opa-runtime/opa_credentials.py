#!/usr/bin/env python3
"""Generate a distinct strong local decision-client credential; do not print it."""
import argparse
import os
import re
import secrets
import sys
from gate04_common import *

def read_token(path):
    if path.is_symlink() or not path.is_file() or (os.name=="posix" and path.stat().st_mode & 0o077):
        raise g1.CheckError("Token missing or not private")
    value=path.read_text(encoding="utf-8")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}",value): raise g1.CheckError("Expected generated token in private file")
    return value

def create_token(path):
    path.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
    if path.parent.is_symlink() or (os.name=="posix" and path.parent.stat().st_mode & 0o077):
        raise g1.CheckError("Token directory is not private")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"w",encoding="utf-8") as f: f.write(secrets.token_urlsafe(32))
    return path

def main():
    p=argparse.ArgumentParser(description=__doc__); cli_args(p); a=p.parse_args()
    try:
        lab,p2,p3,cfg=read_cli(a); prior(a.evidence_dir,lab,p2,p3,cfg)
        create_token(a.token)
        print("Decision-client credential created in private ignored file; no values printed.")
    except (OSError,ValueError,TypeError,g1.CheckError,g1.ConfigError):
        print("Credential generation stopped; review evidence, permissions and existing token.",file=sys.stderr); return 2
    return 0
if __name__=="__main__": sys.exit(main())
