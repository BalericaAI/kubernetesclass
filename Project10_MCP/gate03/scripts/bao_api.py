"""Bounded HTTPS-only OpenBao API client. Never log tokens or response bodies."""
import ssl
import socket
from pathlib import Path
from getpass import getpass
import httpx
from pki_contracts import *

class BaoError(Exception):
    def __init__(self,code):
        self.code=code
        super().__init__(f"OpenBao API status {code}")

class Bao:
    def __init__(self,bootstrap_cert,listener_cert,token=None):
        self.bootstrap=Path(bootstrap_cert)
        self.listener=read_cert(listener_cert)
        root=read_cert(bootstrap_cert)
        check_ca(root,BOOT_ROOT_CN,0)
        # Validate the public leaf supplied by the ceremony, not an arbitrary remote CA.
        self.listener.verify_directly_issued_by(root)
        require(self.listener.subject==name(API_HOST) and valid_time(self.listener) and p384(self.listener.public_key()),"Listener certificate invalid")
        require(list(self.listener.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)==listener_sans(),"Listener SAN")
        require(list(self.listener.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)==[ExtendedKeyUsageOID.SERVER_AUTH],"Listener EKU")
        ctx=ssl.create_default_context(cafile=str(self.bootstrap))
        ctx.minimum_version=ssl.TLSVersion.TLSv1_3
        ctx.maximum_version=ssl.TLSVersion.TLSv1_3
        with socket.create_connection(("127.0.0.1",18200),timeout=5) as raw:
            with ctx.wrap_socket(raw,server_hostname="127.0.0.1") as conn:
                peer=x509.load_der_x509_certificate(conn.getpeercert(binary_form=True))
                require(fingerprint(peer)==fingerprint(self.listener) and conn.version()=="TLSv1.3","Unexpected listener fingerprint or protocol")
        self.client=httpx.Client(base_url=API_URL,verify=ctx,trust_env=False,follow_redirects=False,timeout=15)
        self.token=token
    def close(self):self.client.close()
    def __enter__(self):return self
    def __exit__(self,*args):self.close()
    def request(self,method,path,body=None,token=None,expect=(200,204)):
        # Token override is explicit. Empty string means deliberately unauthenticated.
        chosen=self.token if token is None else token
        headers={"X-Vault-Token":chosen} if chosen else {}
        r=self.client.request(method,"/v1/"+path,headers=headers,json=body)
        if r.status_code not in expect:raise BaoError(r.status_code)
        return r.json() if r.content else {}
    def get(self,path,token=None):return self.request("GET",path,token=token)
    def post(self,path,body,token=None):return self.request("POST",path,body,token=token)
    def health(self):
        r=self.get("sys/health",token="")
        require(r.get("initialized") is True and r.get("sealed") is False and r.get("standby") is False and r.get("version")==VERSION,
                "Expected initialized unsealed active OpenBao "+VERSION)
        return r
    def denied(self,path,body,token,status=(403,)):
        try:
            self.request("POST",path,body,token=token)
        except BaoError as exc:
            return exc.code in status
        return False
    def make_token(self,p):
        response=self.post("auth/token/create",{"policies":[p.policy],"no_default_policy":True,
                  "ttl":"10m","explicit_max_ttl":"10m","renewable":False,
                  "display_name":"gate03-ephemeral-"+p.role})
        a=response["auth"]
        require(set(a.get("policies",[]))=={p.policy} and 0<a["lease_duration"]<=600 and a["renewable"] is False,"Unexpected token privileges/TTL")
        return a["client_token"]
    def revoke(self,token):
        self.post("auth/token/revoke",{"token":token})

def public_inputs(d):
    p=Path(d)
    root=read_cert(p/"root.crt")
    check_ca(root,ROOT_CN,1)
    issuers={}
    for mount,cn in MOUNTS.items():
        cert=read_cert(p/f"{mount}.crt");check_ca(cert,cn,0,root);issuers[mount]=cert
    require(len({spki(x.public_key()) for x in [root,*issuers.values()]})==3,"Root and issuers must have distinct keys")
    return root,issuers

def issue(bao,p,token,issuer,k=None,csr=None):
    k=k or key()
    if csr is None:
        csr=make_csr(k,p.cn)
        validate_csr(csr,p.cn)
    # The optional CSR parameter is only for controlled negative tests of actual server ACL/role behavior.
    r=bao.post(p.path,sign_body(p,csr),token=token)["data"]
    require("private_key" not in r,"CSR signing must not return a private key")
    cert=x509.load_pem_x509_certificate(r["certificate"].encode())
    check_leaf(cert,issuer,k,p.cn,[x509.DNSName(p.cn)],p.eku,LEAF_SECONDS)
    require(fingerprint(x509.load_pem_x509_certificate(r["issuing_ca"].encode()))==fingerprint(issuer),"Unexpected issuing CA")
    return k,cert

def safe_token(bao,p):
    """Context manager removes short-lived token even if a check fails."""
    from contextlib import contextmanager
    @contextmanager
    def manager():
        token=bao.make_token(p)
        try:yield token
        finally:bao.revoke(token)
    return manager()
