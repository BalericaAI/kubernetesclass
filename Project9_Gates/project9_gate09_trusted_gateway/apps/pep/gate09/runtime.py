"""Only the dedicated mTLS listener may construct this trusted resolver.
No plaintext API, IP trust, or caller-controlled trust switch."""
from contextlib import asynccontextmanager
from pathlib import Path
import hashlib, os, ssl
import uvicorn
from pep.identity import parse_trusted_kong_identity
from pep.routing import load_routes,RequestRejected
from pep.config import Settings,routes_path
from pep.main import create_app
from gate08.transport import TransportConfig,client,HttpPolicy,HttpBackend

TLS=Path("/run/pep-upstream-tls")
TRUSTED=frozenset({"chewbacca","darth-malgus","hk-47","chopper"})
class KongMTLSIdentity:
    """Trust only within the dedicated TLS server that requires the exclusive Kong CA."""
    async def resolve(self,request):
        # Uvicorn does not expose a peer certificate to ASGI. The assertion is
        # valid ONLY because every connection to this listener requires a
        # client certificate verified against a dedicated CA.
        subject=parse_trusted_kong_identity(request.headers,peer_verified=True)
        if subject.principal not in TRUSTED:
            raise RequestRejected(401,"invalid_identity")
        return subject

def build_app(config):
    ctx,token=config.credential();routes=load_routes(routes_path())
    pc=client(verify=ctx,timeout=2);bc=client(timeout=3)
    app=create_app(Settings(config.revision),identity=KongMTLSIdentity(),policy=HttpPolicy(pc,config,token),
        backend=HttpBackend(bc,config.domain,routes),routes=routes,locked=False)
    @asynccontextmanager
    async def lifespan(_):
        async with pc,bc:yield
    app.router.lifespan_context=lifespan
    return app

def tls_config(app,folder=TLS,port=8080,host="0.0.0.0",expected_ca_hash=None):
    ca=folder/"client-ca.crt"
    raw=ca.read_bytes()
    if not expected_ca_hash or hashlib.sha256(raw).hexdigest()!=expected_ca_hash or len(raw)>65536:
        raise ValueError("Dedicated client CA mismatch")
    c=uvicorn.Config(app,host=host,port=port,ssl_certfile=str(folder/"tls.crt"),ssl_keyfile=str(folder/"tls.key"),
        ssl_ca_certs=str(ca),ssl_cert_reqs=ssl.CERT_REQUIRED,ssl_version=ssl.PROTOCOL_TLS_SERVER,
        access_log=False,log_level="warning",server_header=False,proxy_headers=False,
        limit_concurrency=64,timeout_keep_alive=5,h11_max_incomplete_event_size=16384)
    c.load()
    if c.ssl is None or c.ssl.verify_mode!=ssl.CERT_REQUIRED:raise ValueError("mTLS listener not enforced")
    c.ssl.minimum_version=ssl.TLSVersion.TLSv1_2
    return c

def main():
    try:c=tls_config(build_app(TransportConfig.from_env()),expected_ca_hash=os.environ["KONG_CLIENT_CA_SHA256"])
    except (OSError,ValueError,KeyError,ssl.SSLError):raise SystemExit("Invalid reviewed Gate 09 TLS/transport configuration") from None
    uvicorn.Server(c).run()
if __name__=="__main__":main()
