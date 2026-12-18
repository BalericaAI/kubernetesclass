"""FastAPI backend: fixed operations; authorization belongs to later Gates."""
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Request
import uvicorn

from .config import Settings
from .operations import execute
from .schemas import Health, Operation, Receipt
from .telemetry import emit_receipt

TRACE_HEADER = "X-Trace-ID"


async def request_trace(request: Request) -> UUID:
    """Validate metadata and reject payloads before generating a receipt."""
    if request.url.query:
        raise HTTPException(400, "Unexpected query")
    # No operation accepts a request body. Reject streams on the first
    # nonempty chunk instead of allocating an unbounded request buffer.
    for value in request.headers.getlist("content-length"):
        if value != "0":
            raise HTTPException(400, "Unexpected request body")
    async for chunk in request.stream():
        if chunk:
            raise HTTPException(400, "Unexpected request body")
    values = request.headers.getlist(TRACE_HEADER)
    if not values:
        return uuid4()
    if len(values) != 1 or len(values[0]) != 36:
        raise HTTPException(400, "Invalid trace identifier")
    try:
        trace = UUID(values[0])
        if str(trace) != values[0]:
            raise ValueError
    except ValueError:
        raise HTTPException(400, "Invalid trace identifier") from None
    # Trace ID correlates evidence; it is NOT an authenticated identity.
    return trace


def create_app(settings: Settings) -> FastAPI:
    app = FastAPI(title="Kingdoms lab", docs_url=None, redoc_url=None, openapi_url=None,
                  redirect_slashes=False)

    @app.get("/healthz", response_model=Health)
    async def health() -> Health:
        return Health(resource=settings.resource, status="ok")

    @app.get("/readyz", response_model=Health)
    async def ready() -> Health:
        return Health(resource=settings.resource, status="ready")

    async def dispatch(request: Request, operation: Operation) -> Receipt:
        trace = await request_trace(request)
        receipt = execute(settings, operation, trace)
        emit_receipt(receipt)
        return receipt

    @app.get("/read", response_model=Receipt)
    async def read(request: Request):
        return await dispatch(request, "read")

    @app.get("/status", response_model=Receipt)
    async def status(request: Request):
        return await dispatch(request, "status")

    @app.post("/write", response_model=Receipt)
    async def write(request: Request):
        return await dispatch(request, "write")

    @app.post("/restart", response_model=Receipt)
    async def restart(request: Request):
        return await dispatch(request, "restart")

    @app.delete("/delete", response_model=Receipt)
    async def delete(request: Request):
        return await dispatch(request, "delete")

    return app


def main():
    try:
        settings = Settings.from_env()
    except ValueError:
        raise SystemExit("Invalid reviewed kingdom configuration") from None
    uvicorn.run(create_app(settings), host="0.0.0.0", port=settings.port,
                access_log=False, server_header=False, proxy_headers=False,
                limit_concurrency=64, timeout_keep_alive=5)


if __name__ == "__main__":
    main()
