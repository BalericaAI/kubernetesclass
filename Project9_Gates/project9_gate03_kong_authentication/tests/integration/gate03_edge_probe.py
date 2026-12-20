"""Independent HTTPS case matrix; fixed localhost tunnel and validated TLS/SNI."""
from __future__ import annotations
import http.client
import json
import socket
import ssl
from uuid import uuid4

USERS=("chewbacca","darth-malgus","hk-47")
OPERATIONS=(("GET","read"),("GET","status"),("POST","write"),("POST","restart"),("DELETE","delete"))

class TunnelHTTPS(http.client.HTTPSConnection):
    def connect(self):
        sock=socket.create_connection(("127.0.0.1",self.port),self.timeout)
        try: self.sock=self._context.wrap_socket(sock,server_hostname=self.host)
        except BaseException:
            sock.close(); raise

def fetch(host,port,context,method,path,headers,body=None):
    c=TunnelHTTPS(host,port,timeout=6,context=context)
    try:
        c.putrequest(method,path,skip_host=True,skip_accept_encoding=True)
        c.putheader("Host",host)
        c.putheader("Connection","close")
        for name,value in headers: c.putheader(name,value)
        if body is not None: c.putheader("Content-Length",str(len(body)))
        elif method=="POST": c.putheader("Content-Length","0")
        c.endheaders(body)
        r=c.getresponse()
        data=r.read(8193)
        if r.status==200 and len(data)<=8192:
            return r.status,json.loads(data)
        return r.status,None
    except (OSError,http.client.HTTPException,ValueError,UnicodeError):
        return None,None
    finally: c.close()

def cases(rotated):
    items=[]
    for kingdom in ("falcon","lindworm"):
        for user in USERS:
            for method,op in OPERATIONS:
                items.append((f"{kingdom}-{user}-{op}",method,f"/{kingdom}/{op}",user,200,kingdom,op,"normal"))
        for mode in ("missing","invalid","spoof-no-key","query","body"):
            method="POST" if mode=="body" else "GET"
            op="write" if mode=="body" else "read"
            path=f"/{kingdom}/{op}"+("?apikey=synthetic-invalid-only" if mode=="query" else "")
            items.append((f"{kingdom}-{mode}",method,path,None,401,kingdom,op,mode))
        if rotated:
            items.append((f"{kingdom}-revoked","GET",f"/{kingdom}/read","chewbacca",401,kingdom,"read","revoked"))
    for user in USERS:
        for mode in ("normal","spoof"):
            items.append((f"identity-{user}-{mode}","GET","/gate03/identity",user,200,"identity",None,mode))
    for mode in ("missing","invalid","spoof-no-key"):
        items.append((f"identity-{mode}","GET","/gate03/identity",None,401,"identity",None,mode))
    if rotated: items.append(("identity-revoked","GET","/gate03/identity","chewbacca",401,"identity",None,"revoked"))
    return items

def run(host,port,cafile,keys,old_key,rotated):
    ctx=ssl.create_default_context(cafile=str(cafile))
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    records=[]
    for ident,method,path,user,expected,resource,operation,mode in cases(rotated):
        trace=str(uuid4())
        headers=[("X-Trace-ID",trace)]
        if mode in ("normal","spoof"): headers.append(("apikey",keys[user]))
        elif mode=="invalid": headers.append(("apikey","synthetic-invalid-only"))
        elif mode=="revoked": headers.append(("apikey",old_key))
        if mode in ("spoof","spoof-no-key"):
            other=next(u for u in USERS if u!=user)
            headers.extend([("X-Consumer-Username",other),("x-consumer-username",other),
                            ("X-Consumer-ID",str(uuid4())),("x-consumer-id",str(uuid4())),
                            ("X-Credential-Identifier","synthetic-forged-id"),("X-Anonymous-Consumer","true")])
        body=None
        if mode=="body":
            body=b"apikey=synthetic-invalid-only"
            headers.append(("Content-Type","application/x-www-form-urlencoded"))
        status,obj=fetch(host,port,ctx,method,path,headers,body)
        # Return only ephemeral evidence; downstream validator white-lists receipt fields.
        records.append((ident,trace,status,obj))
    return records
