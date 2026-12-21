"""Native TLS peer binding for pinned Uvicorn h11; no trust in incoming HTTP identity alone."""
import contextvars
import hashlib
import json
import ssl
import uuid
from importlib.metadata import version
from pathlib import Path
from uvicorn import Config,Server
from uvicorn.protocols.http.h11_impl import H11Protocol
from starlette.responses import JSONResponse
from p10_mcp.server import build_app
from p10_mcp.dispatcher import Dispatcher,DispatchError
from upstream_contracts import *
from oauth_contracts import Verifier,Denied,load_verifier
OAUTH=contextvars.ContextVar("p10_oauth",default=None)

IDENTITY=contextvars.ContextVar("p10_identity",default=None)
def emit(event,**fields):
    print(json.dumps({"event":event,**fields},separators=(",",":")),flush=True)
class BoundProtocol(H11Protocol):
    """The peer DER comes only from the serving SSL transport, never ASGI headers."""
    def connection_made(self,transport):
        super().connection_made(transport)
        ssl_object=transport.get_extra_info("ssl_object")
        der=ssl_object.getpeercert(binary_form=True) if ssl_object else None
        protocol=ssl_object.version() if ssl_object else None
        app=self.app
        async def bound(scope,receive,send):
            scope["p10_peer_der"]=der;scope["p10_tls_version"]=protocol
            await app(scope,receive,send)
        self.app=bound

class TrustedDispatcher(Dispatcher):
    async def call(self,operation,arguments):
        identity=IDENTITY.get()
        principal=OAUTH.get()
        if identity is None or principal is None:raise DispatchError("UNTRUSTED_GATEWAY",str(uuid.uuid4()))
        receipt=await super().call(operation,arguments)
        emit("trusted_tool_receipt",**identity.model_dump(),receipt_id=receipt.request_id,
             operation=receipt.operation,kingdom=receipt.kingdom,oauth_client=principal.client_id,oauth_subject=principal.subject)
        return receipt

class BoundMiddleware:
    def __init__(self,app,approved,client,verifier):
        self.app=app;self.approved=approved;self.client=client;self.verifier=verifier
        self.peer_hash=fingerprint(approved);self.client_hash=fingerprint(client)
    async def __call__(self,scope,receive,send):
        if scope["type"]=="lifespan":return await self.app(scope,receive,send)
        if scope["type"]!="http":return
        peer=scope.get("p10_peer_der");peer_hash=hashlib.sha256(peer).hexdigest() if peer else None
        reason="unapproved_peer"
        allowed=(scope.get("p10_tls_version")=="TLSv1.3" and peer_hash==self.peer_hash
                 and self.approved.not_valid_before_utc<=now()<self.approved.not_valid_after_utc)
        identity=None
        if allowed:
            reason="invalid_forwarding"
            try:
                data={}
                for h,v in scope["headers"]:
                    if h.startswith(b"x-p10-"):
                        require(h in HEADERS and HEADERS[h] not in data,"Unknown or duplicate forwarded field")
                        data[HEADERS[h]]=v.decode("ascii")
                    require(h != b"origin","Forbidden header")
                identity=Identity.model_validate(data)
                require(identity.client_serial==serial_hex(self.client) and identity.client_cert_sha256==self.client_hash
                        and self.client.not_valid_before_utc<=now()<self.client.not_valid_after_utc,"Client binding")
                require(scope["path"]=="/mcp" and not scope["query_string"],"Only MCP path")
            except (ValueError,UnicodeError,KeyError):identity=None
        if identity is None:
            deny=uuid.uuid4().hex
            emit("upstream_reject",deny_id=deny,reason=reason,peer_sha256=peer_hash)
            return await JSONResponse({"error":"upstream_denied"},status_code=403,
                headers={"X-P10-MCP-Deny-ID":deny})(scope,receive,send)
        try:
            values=[v for h,v in scope["headers"] if h==b"authorization"]
            if not values:raise Denied("missing_token")
            if len(values)!=1 or not values[0].startswith(b"Bearer "):raise Denied("malformed_token")
            try:bearer=values[0][7:].decode("ascii")
            except UnicodeError:raise Denied("malformed_token") from None
            principal=self.verifier.authorize(bearer,identity.client_identity)
        except Denied as exc:
            emit("oauth_decision",gateway_request_id=identity.gateway_request_id,decision="deny",reason=exc.reason,status=exc.status,
                 peer_sha256=peer_hash,client_cert_sha256=identity.client_cert_sha256)
            return await JSONResponse({"error":"oauth_denied"},status_code=exc.status,
                headers={"Cache-Control":"no-store",**({"WWW-Authenticate":'Bearer error="invalid_token"'} if exc.status==401 else {"WWW-Authenticate":'Bearer error="insufficient_scope"'} if exc.reason=="missing_scope" else {})})(scope,receive,send)
        emit("oauth_decision",gateway_request_id=identity.gateway_request_id,decision="allow",reason="verified_identity",
             status=200,oauth_client=principal.client_id,oauth_subject=principal.subject,
             peer_sha256=peer_hash,client_cert_sha256=identity.client_cert_sha256)
        # Do not expose bearer to MCP tools or backend. Context carries only approved principal.
        scope=dict(scope,headers=[(h,v) for h,v in scope["headers"] if h!=b"authorization"])
        token=IDENTITY.set(identity);ot=OAUTH.set(principal);status=0
        async def send_bound(msg):
            nonlocal status
            if msg["type"]=="http.response.start":status=msg["status"]
            await send(msg)
        try:await self.app(scope,receive,send_bound)
        finally:
            IDENTITY.reset(token);OAUTH.reset(ot)
            emit("upstream_request",**identity.model_dump(),peer_sha256=peer_hash,tls="TLSv1.3",status=status)
def build_server(public,cert,key,trust,port=8443,host="0.0.0.0",dispatcher=None,verifier=None):
    require(version("uvicorn")=="0.52.1" and version("mcp")==SDK_VERSION,"Pinned protocol and SDK required")
    public=Path(public)
    root,infra,client_ca=(loadcrt(public/(k+".crt")) for k in ("root","infra_ca","client_ca"))
    ca_check(root,ROOT_CN,1);ca_check(infra,INFRA_CA_CN,0,root);ca_check(client_ca,CLIENT_CA_CN,0,root)
    approved,client=(loadcrt(public/(k+".crt")) for k in ("upstream-client","client"))
    for leaf,issuer,cn in ((approved,infra,UPSTREAM),(client,client_ca,CLIENT)):
        leaf.verify_directly_issued_by(issuer)
        require(leaf.subject==name(cn) and leaf.not_valid_before_utc<=now()<leaf.not_valid_after_utc
                and list(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)==[x509.DNSName(cn)]
                and list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)==[ExtendedKeyUsageOID.CLIENT_AUTH],"Peer profile")
    server=loadcrt(cert)
    leaf_check(server,loadkey(key),infra,MCP_HOST,ExtendedKeyUsageOID.SERVER_AUTH)
    validate_chain(cert,server,infra)
    require(fingerprint(server)==fingerprint(loadcrt(public/"mcp-server.crt")),"Server certificate drift")
    verifier=verifier or load_verifier(public)
    emit("oauth_keyset",jwks_sha256=verifier.jwks_sha256)
    app=BoundMiddleware(build_app(dispatcher or TrustedDispatcher(),[MCP_HOST+":8443"]),approved,client,verifier)
    cfg=Config(app,host=host,port=port,http=BoundProtocol,ws="none",proxy_headers=False,access_log=False,
               timeout_keep_alive=0,limit_concurrency=32,workers=1,ssl_certfile=str(cert),ssl_keyfile=str(key),
               ssl_ca_certs=str(trust),ssl_cert_reqs=ssl.CERT_REQUIRED)
    cfg.load();ctx=cfg.ssl
    ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    ctx.num_tickets=0;ctx.options|=ssl.OP_NO_TICKET
    def sni(conn,requested,context):
        if requested==MCP_HOST:return None
        emit("upstream_sni_reject",reason="unrecognized_server_name")
        return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
    ctx.set_servername_callback(sni)
    emit("upstream_tls_policy",client_certificate_required=ctx.verify_mode==ssl.CERT_REQUIRED,
         tls_min=ctx.minimum_version.name,tls_max=ctx.maximum_version.name,server_name=MCP_HOST,
         server_sha256=fingerprint(server),approved_peer_sha256=fingerprint(approved))
    return Server(cfg)
if __name__=="__main__":
    build_server("/public","/tls/tls.crt","/tls/tls.key","/public/upstream-trust.crt").run()
