"""Generate independent lab trust roots and short-lived leaves outside source control."""
import argparse, hashlib, os, re, subprocess, sys
from pathlib import Path

def openssl(*args):
    p=subprocess.run(["openssl",*map(str,args)],capture_output=True,timeout=60)
    if p.returncode: raise ValueError("OpenSSL operation failed; inspect local certificates")
    return p.stdout

def hostname(name):
    if len(name)>253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",x) for x in name.split(".")) or "." not in name:
        raise ValueError("Exact DNS hostname required; no wildcard")
    return name

def generate(folder,host,extras=()):
    names=list(dict.fromkeys(hostname(x) for x in (host,*extras)))
    os.umask(0o077)
    folder=folder.resolve()
    folder.mkdir(parents=True,mode=0o700,exist_ok=False)
    for role in ("server","client"):
        ca=folder/(role+"-ca")
        leaf=folder/role
        openssl("req","-x509","-newkey","rsa:3072","-nodes","-sha256","-days","90","-subj","/CN=Gate09-"+role+"-CA","-keyout",str(ca)+".key","-out",str(ca)+".crt","-addext","basicConstraints=critical,CA:TRUE,pathlen:0","-addext","keyUsage=critical,keyCertSign,cRLSign")
        cn=names[0] if role=="server" else "gate09-kong"
        openssl("req","-new","-newkey","rsa:3072","-nodes","-subj","/CN="+cn,"-keyout",str(leaf)+".key","-out",str(leaf)+".csr")
        ext=folder/(role+".ext")
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage="+("serverAuth\nsubjectAltName="+",".join("DNS:"+n for n in names) if role=="server" else "clientAuth")+"\n")
        openssl("x509","-req","-in",str(leaf)+".csr","-CA",str(ca)+".crt","-CAkey",str(ca)+".key","-CAcreateserial","-days","30","-sha256","-extfile",ext,"-out",str(leaf)+".crt")
        for n in (str(leaf)+".csr",str(ca)+".srl",str(ext)):Path(n).unlink()
    return verify(folder,host)

def verify(folder,host,expected=None):
    if folder.is_symlink() or (os.name=="posix" and folder.stat().st_mode & 0o077):raise ValueError("Private TLS directory required")
    hashes={}
    for role,purpose in (("server","sslserver"),("client","sslclient")):
        ca=folder/(role+"-ca.crt"); cert=folder/(role+".crt"); key=folder/(role+".key")
        if any(p.is_symlink() for p in (ca,cert,key)) or (os.name=="posix" and key.stat().st_mode & 0o077):raise ValueError("Unsafe key file")
        openssl("verify","-CAfile",ca,"-purpose",purpose,* (["-verify_hostname",hostname(host)] if role=="server" else []),cert)
        for crt in (ca,cert):openssl("x509","-in",crt,"-noout","-checkend","86400")
        if openssl("x509","-in",cert,"-noout","-pubkey")!=openssl("pkey","-in",key,"-pubout"):raise ValueError("Certificate/key mismatch")
        hashes[role+"_ca_sha256"]=hashlib.sha256(ca.read_bytes()).hexdigest()
    if hashes["client_ca_sha256"]==hashes["server_ca_sha256"] or expected and any(hashes[k]!=expected[k] for k in hashes):raise ValueError("Independent approved roots required")
    return hashes

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--directory",type=Path,default=Path("build/gate09-tls"));p.add_argument("--hostname",required=True);p.add_argument("--extra-san",action="append",default=[])
    a=p.parse_args()
    try:
        for k,v in generate(a.directory,a.hostname,a.extra_san).items():print(k,v)
    except (OSError,ValueError,subprocess.TimeoutExpired):print("TLS generation stopped; use a fresh private directory and approved DNS names.",file=sys.stderr);return 2
    return 0
if __name__=="__main__":sys.exit(main())
