"""Generate distinct private key-auth credentials; do not apply automatically."""
from common9 import *
import os,secrets
def main():
    p=argparse.ArgumentParser(description=__doc__);args9(p);p.add_argument("--directory",type=Path,default=ROOT/"build/gate09-credentials");a=p.parse_args()
    try:
        lab,*_=configs9(a)
        a.directory.mkdir(parents=True,mode=0o700,exist_ok=True)
        if a.directory.is_symlink() or (os.name=="posix" and a.directory.stat().st_mode & 0o077):raise ValueError("Unsafe directory")
        if any((a.directory/(n+".json")).exists() for n in (CHOPPER,NEWKEY)):raise ValueError("Existing credential")
        for n in (CHOPPER,NEWKEY):
            m=meta9(lab,n,"security-testing");m["labels"]["konghq.com/credential"]="key-auth"
            cred3.private_write(a.directory/(n+".json"),{"apiVersion":"v1","kind":"Secret","metadata":m,"type":"Opaque","stringData":{"key":secrets.token_urlsafe(32)}})
        print("Created two private Secret files. No cluster changes.")
    except (OSError,ValueError,g1.ConfigError,TypeError):print("Credential generation stopped.",file=sys.stderr);return 2
    return 0
if __name__=="__main__":sys.exit(main())
