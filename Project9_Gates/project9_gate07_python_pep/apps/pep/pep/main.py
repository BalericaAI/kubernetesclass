"""FastAPI shell, immutable route contracts and deliberately locked Gate 07 entry point."""
from uuid import uuid4
import anyio
import uvicorn
from fastapi import FastAPI,Request
from fastapi.responses import JSONResponse
from starlette.requests import ClientDisconnect
from .config import Settings,routes_path
from .identity import LockedIdentity
from .policy_client import LockedPolicy
from .backend_client import LockedBackend
from .routing import load_routes,match_route,RequestRejected
from .schemas import Identity
from .enforcement import enforce
from .telemetry import emit,make_event

SPOOF_HEADERS={"x-role","x-roles","x-user-role","x-principal","x-resource","x-operation","x-upstream-url","x-http-method-override","x-method-override","apikey","authorization"}
ALL_METHODS=["GET","POST","DELETE","PUT","PATCH","OPTIONS","HEAD","TRACE","CONNECT"]

async def check_request(request):
    headers=request.scope.get("headers",[])
    if len(headers)>64 or sum(len(k)+len(v) for k,v in headers)>16384:
        raise RequestRejected(400,"invalid_headers")
    if any(k.decode("ascii","ignore").lower() in SPOOF_HEADERS for k,_ in headers):
        raise RequestRejected(400,"invalid_headers")
    content=request.headers.getlist("content-length")
    if request.headers.getlist("transfer-encoding") or len(content)>1 or (content and content[0]!="0"):
        raise RequestRejected(400,"unexpected_body")
    try:
        with anyio.fail_after(2):
            async for chunk in request.stream():
                if chunk: raise RequestRejected(400,"unexpected_body")
    except TimeoutError:
        raise RequestRejected(408,"request_timeout") from None
    except ClientDisconnect:
        raise RequestRejected(400,"invalid_request") from None

def create_app(settings,*,identity,policy,backend,routes,sink=emit,locked:bool):
    app=FastAPI(title="Project 9 PEP",docs_url=None,redoc_url=None,openapi_url=None,redirect_slashes=False)
    @app.get("/healthz")
    async def health(): return {"status":"ok"}
    @app.get("/readyz")
    async def ready():
        return {"status":"ready","accepting_operations":not locked}

    @app.api_route("/{rest:path}",methods=ALL_METHODS)
    async def operation(request:Request):
        # Generate a new UUID even if a caller provided X-Trace-ID. Trace is not authentication.
        trace=str(uuid4())
        route=None
        try:
            route=match_route(routes,request.method,request.scope["path"],request.scope.get("raw_path"),request.scope.get("query_string"))
            await check_request(request)
            if locked: raise RequestRejected(503,"identity_boundary_unavailable")
            with anyio.fail_after(2):
                subject=await identity.resolve(request)
            if type(subject) is not Identity:
                raise RequestRejected(401,"invalid_identity")
        except RequestRejected as exc:
            fields=dict(resource=route.resource,operation=route.operation) if route else {}
            sink(make_event(trace,"request_rejected",exc.code,http_status=exc.status,**fields))
            return JSONResponse({"error":exc.code,"trace_id":trace},status_code=exc.status,headers={"X-Trace-ID":trace,"Cache-Control":"no-store"})
        except Exception:
            sink(make_event(trace,"request_rejected","identity_boundary_unavailable",http_status=503))
            return JSONResponse({"error":"identity_boundary_unavailable","trace_id":trace},status_code=503,headers={"X-Trace-ID":trace,"Cache-Control":"no-store"})
        out=await enforce(route,subject,trace,settings,policy,backend,sink)
        body=out.receipt.model_dump(mode="json") if out.receipt else {"error":out.code,"trace_id":trace}
        return JSONResponse(body,status_code=out.status,headers={"X-Trace-ID":trace,"Cache-Control":"no-store"})
    return app

def deployed_app(settings):
    return create_app(settings,identity=LockedIdentity(),policy=LockedPolicy(),backend=LockedBackend(),
                      routes=load_routes(routes_path()),locked=True)
def main():
    try: app=deployed_app(Settings.from_env())
    except (OSError,ValueError,KeyError):
        raise SystemExit("Invalid reviewed PEP configuration") from None
    uvicorn.run(app,host="0.0.0.0",port=8080,access_log=False,log_level="warning",server_header=False,proxy_headers=False,
                limit_concurrency=64,timeout_keep_alive=5,h11_max_incomplete_event_size=16384)
if __name__=="__main__": main()
