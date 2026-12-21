"""Real loopback mutual TLS, deliberately unrelated to the future NGINX gateway."""
import socket
import ssl
import threading
from pathlib import Path
from tempfile import TemporaryDirectory
from pki_contracts import *

def handshake(root,server,client,server_issuer,client_issuer,hostname=SERVER.cn):
    """Returns independent observations from server and client, never private content."""
    sk,sc=server;ck,cc=client if client else (None,None)
    with TemporaryDirectory(prefix="p10-tls-proof-") as temp:
        p=Path(temp);write_new(p/"trust.crt",cert_bytes(root))
        write_key(p/"s.key",sk);write_new(p/"s.crt",cert_bytes(sc)+cert_bytes(server_issuer))
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_3;ctx.maximum_version=ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(p/"s.crt",p/"s.key");ctx.load_verify_locations(p/"trust.crt");ctx.verify_mode=ssl.CERT_REQUIRED
        cli=ssl.create_default_context(cafile=p/"trust.crt")
        cli.minimum_version=ssl.TLSVersion.TLSv1_3;cli.maximum_version=ssl.TLSVersion.TLSv1_3
        if client:
            write_key(p/"c.key",ck);write_new(p/"c.crt",cert_bytes(cc)+(cert_bytes(client_issuer) if client_issuer else b""))
            cli.load_cert_chain(p/"c.crt",p/"c.key")
        result={"server":"INCONCLUSIVE","client":"INCONCLUSIVE"}
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0));listener.listen(1);listener.settimeout(5)
            addr=listener.getsockname()
            def serve():
                try:
                    raw,_=listener.accept()
                    with raw:
                        raw.settimeout(5)
                        with ctx.wrap_socket(raw,server_side=True) as tls:
                            peer=x509.load_der_x509_certificate(tls.getpeercert(binary_form=True))
                            if cc is None or fingerprint(peer)!=fingerprint(cc):return
                            if tls.version()=="TLSv1.3" and tls.recv(1)==b"P":
                                tls.sendall(b"A");result["server"]="PASS"
                except ssl.SSLCertVerificationError:result["server"]="VERIFY_REJECT"
                except ssl.SSLError:result["server"]="TLS_REJECT"
                except OSError:pass
            worker=threading.Thread(target=serve,daemon=True);worker.start()
            try:
                with socket.create_connection(addr,timeout=5) as raw:
                    with cli.wrap_socket(raw,server_hostname=hostname) as tls:
                        tls.sendall(b"P")
                        if tls.recv(1)==b"A" and tls.version()=="TLSv1.3":result["client"]="PASS"
            except ssl.SSLCertVerificationError:result["client"]="VERIFY_REJECT"
            except ssl.SSLError:result["client"]="TLS_REJECT"
            except OSError:pass
            finally:worker.join(7)
        return result

def proofs(root,issuers,server,client):
    s=issuers[SERVER.mount];c=issuers[CLIENT.mount]
    wrongk=key()
    wrong=build_cert(name(CLIENT.cn),wrongk.public_key(),name(CLIENT.cn),wrongk,seconds=300,
                   sans=[x509.DNSName(CLIENT.cn)],eku=CLIENT.eku)
    return {
      "trusted-mtls-chain":handshake(root,server,client,s,c)=={"server":"PASS","client":"PASS"},
      "no-client-certificate":handshake(root,server,None,s,None)["server"]=="TLS_REJECT",
      "unknown-client-issuer":handshake(root,server,(wrongk,wrong),s,None)["server"]=="VERIFY_REJECT",
      "wrong-client-eku":handshake(root,server,server,s,s)["server"]=="VERIFY_REJECT",
      "wrong-server-hostname":handshake(root,server,client,s,c,hostname="not-the-gateway.invalid")["client"]=="VERIFY_REJECT",
      "trusted-mtls-after":handshake(root,server,client,s,c)=={"server":"PASS","client":"PASS"}
    }
