"""Image entrypoint: no arbitrary shell commands or runtime-configured routes."""
import sys
import logging
from importlib.metadata import version
import uvicorn
from .server import build_app, SDK_VERSION
from .backend import build_backend

def main():
    if version("mcp")!=SDK_VERSION:
        raise SystemExit("Unexpected MCP SDK version: rebuild with the approved lock")
    for name in ("mcp","httpx","httpcore"):
        logging.getLogger(name).setLevel(logging.CRITICAL)
    mode=sys.argv[1] if len(sys.argv)==2 else ""
    if mode in ("falcon","lindworm","mcp"):
        app=build_app() if mode=="mcp" else build_backend(mode)
        uvicorn.run(app,host="0.0.0.0",port=8080,workers=1,access_log=False,
                    proxy_headers=False,server_header=False,timeout_keep_alive=5,
                    limit_concurrency=32,log_level="warning")
    elif mode in ("exercise","denied","after"):
        from .client import main as client_main
        sys.exit(client_main(mode))
    else:
        raise SystemExit("Expected falcon, lindworm, mcp, exercise, denied or after")
if __name__=="__main__":
    main()
