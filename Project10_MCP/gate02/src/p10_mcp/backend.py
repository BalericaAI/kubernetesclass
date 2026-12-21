"""Falcon/Lindworm: isolated, volatile training simulations."""
import json
import threading
from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from .audit import emit
from .contracts import BackendRequest, OUTPUTS, Receipt, parse_arguments

MAX_BYTES = 16_384

class Simulation:
    def __init__(self, kingdom):
        if kingdom not in ("falcon","lindworm"):
            raise ValueError("Invalid configured kingdom")
        self.kingdom=kingdom
        self.notes={"mission":f"{kingdom.capitalize()} training mission",
                    "cargo":f"{kingdom.capitalize()} training cargo"}
        self.writes=0
        self.restart_requests=0
        self._lock=threading.Lock()

    def execute(self, envelope: BackendRequest) -> Receipt:
        args=parse_arguments(envelope.operation,envelope.arguments)
        if args.kingdom!=self.kingdom:
            raise ValueError("wrong kingdom")
        operation=envelope.operation
        with self._lock:
            if operation=="get_kingdom_status":
                data={"state":"healthy-simulation","restart_requests":self.restart_requests,"writes":self.writes}
            elif operation=="list_kingdom_services":
                data={"services":["api","worker"]}
            elif operation=="read_kingdom_data":
                data={"key":args.key,"value":self.notes[args.key]}
            elif operation=="write_kingdom_data":
                self.notes[args.key]=args.value
                self.writes+=1
                data={"key":args.key,"value":args.value,"simulated":True,"writes":self.writes}
            elif operation=="request_kingdom_restart":
                self.restart_requests+=1
                data={"service":args.service,"simulated":True,"restart_requests":self.restart_requests}
            else:
                raise ValueError("unsupported operation")
        return Receipt(request_id=envelope.request_id,kingdom=self.kingdom,operation=operation,
                       data=OUTPUTS[operation].model_validate(data))

def build_backend(kingdom: str):
    simulation=Simulation(kingdom)

    async def health(request: Request):
        return JSONResponse({"status":"ready","kingdom":kingdom,"simulation":True})

    async def operation(request: Request):
        if request.headers.get("content-type","").split(";")[0].strip().lower()!="application/json":
            return JSONResponse({"error":"unsupported_media_type"},status_code=415)
        body=bytearray()
        try:
            async for chunk in request.stream():
                if len(body)+len(chunk)>MAX_BYTES:
                    return JSONResponse({"error":"body_limit"},status_code=413)
                body.extend(chunk)
            envelope=BackendRequest.model_validate_json(bytes(body))
            receipt=simulation.execute(envelope)
        except (ValueError,ValidationError):
            return JSONResponse({"error":"invalid_operation"},status_code=400)
        emit("backend_operation",receipt.request_id,receipt.operation,receipt.kingdom,"success","simulated")
        return JSONResponse(receipt.model_dump(mode="json"))

    return Starlette(routes=[Route("/healthz",health),Route("/operation",operation,methods=["POST"])])
