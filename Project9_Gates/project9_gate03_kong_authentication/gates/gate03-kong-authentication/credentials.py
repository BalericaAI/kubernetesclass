#!/usr/bin/env python3
"""Generate unique keys and Kubernetes Secret JSON in restricted local files only."""
import argparse
import json
import os
import secrets
import sys
from gate03_common import *

def private_write(path,data):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"w",encoding="utf-8") as f: json.dump(data,f,indent=2); f.write("\n")

def read_key(path):
    if path.is_symlink() or not path.is_file() or (os.name=="posix" and path.stat().st_mode & 0o077):
        raise g1.CheckError("Credential file missing or not private")
    obj=json.loads(path.read_text())
    key=obj.get("stringData",{}).get("key")
    if not isinstance(key,str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}",key):
        raise g1.CheckError("Invalid local generated credential")
    return key

def generate(lab,folder,rotate):
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    if folder.is_symlink() or (os.name=="posix" and folder.stat().st_mode & 0o077):
        raise g1.CheckError("Credential directory must be private")
    users=("chewbacca",) if rotate else CONSUMERS
    paths=[folder/(credential_name(u,rotate)+".json") for u in users]
    if any(p.exists() for p in paths): raise g1.CheckError("Refusing to overwrite any existing credential")
    for user,path in zip(users,paths):
        m=metadata(credential_name(user,rotate),"security-testing",lab)
        m["labels"]["konghq.com/credential"]="key-auth"
        private_write(path,{"apiVersion":"v1","kind":"Secret","metadata":m,"type":"Opaque",
                             "stringData":{"key":secrets.token_urlsafe(32)}})
    return paths

def main():
    p=argparse.ArgumentParser(description=__doc__); cli_args(p)
    p.add_argument("--rotate",action="store_true"); p.add_argument("--directory",type=Path,default=ROOT/"build/gate03/credentials")
    a=p.parse_args()
    try:
        lab,previous,cfg=read_configs(a.lab_config,a.gate02_config,a.config)
        prerequisite(a.evidence_dir,lab,previous,cfg)
        paths=generate(lab,a.directory,a.rotate)
        print(f"Created {len(paths)} private Secret files; no key values displayed and no cluster changes.")
    except (OSError,ValueError,TypeError,g1.CheckError,g1.ConfigError):
        print("Credential generation stopped; check private directory, approved config and existing files.",file=sys.stderr); return 2
    return 0
if __name__=="__main__": sys.exit(main())
