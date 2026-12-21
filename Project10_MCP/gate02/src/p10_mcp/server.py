"""Official SDK low-level server; explicit Pydantic dispatch boundary."""
from contextlib import asynccontextmanager
from datetime import timedelta
import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from .contracts import INPUTS, DESCRIPTIONS, Receipt
from .dispatcher import Dispatcher, DispatchError

SDK_VERSION="1.30.0"
PROTOCOL="2025-11-25"
SERVICE_HOST="mcp-server.p10-mcp.svc.cluster.local:8080"
URL="http://"+SERVICE_HOST+"/mcp"
MAX_REQUEST=16_384

class MCPRoute:
    def __init__(self, manager):self.manager=manager
    async def __call__(self, scope, receive, send):
        await self.manager.handle_request(scope,receive,send)

def build_app(dispatcher=None, allowed_hosts=None):
    dispatcher=Dispatcher() if dispatcher is None else dispatcher
    server=Server("project10-kingdoms",version="0.2.0",
                  instructions="Private synthetic Gate 02; no live operations or application authorization.")

    @server.list_tools()
    async def list_tools():
        return [types.Tool(name=name,description=DESCRIPTIONS[name],
                     inputSchema=model.model_json_schema(),outputSchema=Receipt.model_json_schema(),
                     annotations=types.ToolAnnotations(readOnlyHint=name in {
                         "get_kingdom_status","list_kingdom_services","read_kingdom_data"},
                         destructiveHint=False,openWorldHint=False))
                for name,model in INPUTS.items()]

    # Validate ourselves so invalid parameters receive sanitized errors and audit IDs.
    # The published strict input schema is also used by the SDK client for discovery.
    @server.call_tool(validate_input=False)
    async def call_tool(name, arguments):
        try:
            receipt=await dispatcher.call(name,arguments)
            return receipt.model_dump(mode="json")
        except DispatchError as exc:
            return types.CallToolResult(isError=True,content=[
                types.TextContent(type="text",text=f"{exc.code}; request_id={exc.request_id}")])

    security=TransportSecuritySettings(enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts if allowed_hosts is not None else [SERVICE_HOST],
        allowed_origins=[])  # Non-browser lab clients: no supplied Origin is accepted.
    manager=StreamableHTTPSessionManager(app=server,stateless=True,json_response=True,
        security_settings=security,max_request_body_size=MAX_REQUEST)

    @asynccontextmanager
    async def lifespan(app):
        async with manager.run():
            yield

    async def health(request):
        return JSONResponse({"status":"ready","simulation":True,"protocol":PROTOCOL,"sdk":SDK_VERSION})

    return Starlette(routes=[Route("/healthz",health),Route("/mcp",MCPRoute(manager))],
                     lifespan=lifespan,debug=False)
