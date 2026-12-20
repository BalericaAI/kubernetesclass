"""Live clients, but no trusted Kong identity yet. No synthetic identity in runtime."""
from contextlib import asynccontextmanager
from pep.config import Settings,routes_path
from pep.routing import load_routes
from pep.main import create_app
from pep.identity import LockedIdentity
from .transport import TransportConfig,client,HttpPolicy,HttpBackend
import uvicorn

def build(config):
    ctx,token=config.credential()
    routes=load_routes(routes_path())
    p=client(verify=ctx,timeout=2); b=client(timeout=3)
    app=create_app(Settings(config.revision),identity=LockedIdentity(),policy=HttpPolicy(p,config,token),
                   backend=HttpBackend(b,config.domain,routes),routes=routes,locked=True)
    @asynccontextmanager
    async def lifespan(_):
        async with p,b: yield
    app.router.lifespan_context=lifespan
    return app

def main():
    try: app=build(TransportConfig.from_env())
    except (OSError,ValueError,KeyError): raise SystemExit("Invalid reviewed Gate 08 configuration") from None
    uvicorn.run(app,host="0.0.0.0",port=8080,access_log=False,log_level="warning",server_header=False,
        proxy_headers=False,limit_concurrency=64,timeout_keep_alive=5,h11_max_incomplete_event_size=16384)
if __name__=="__main__": main()
