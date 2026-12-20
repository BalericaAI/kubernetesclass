"""Structured events; no raw header, token, body, URL, upstream exception or user trace."""
from datetime import datetime,timezone
from uuid import uuid4
from typing import Literal
from .schemas import StrictModel,CanonicalUUID,Principal,Resource,Operation,Revision

class Event(StrictModel):
    schema_version:Literal["1"]="1"
    trace_id:CanonicalUUID
    event_id:CanonicalUUID
    timestamp:str
    source:Literal["pep"]="pep"
    event_type:Literal["request_rejected","authorization_decision","execution_outcome"]
    principal:Principal|None=None
    resource:Resource|None=None
    operation:Operation|None=None
    decision:Literal["allow","deny","indeterminate"]|None=None
    reason_code:Literal["invalid_path","unexpected_query","method_not_allowed","route_not_found","invalid_headers","unexpected_body","request_timeout","untrusted_identity","invalid_identity","identity_boundary_unavailable","invalid_request","scope_denied","explicit_allow","policy_unavailable","backend_success","backend_failed","backend_timeout"]
    policy_revision:Revision|None=None
    http_status:int|None=None
    execution_outcome:Literal["success","unknown"]|None=None
    backend_event_id:CanonicalUUID|None=None
def make_event(trace_id,event_type,reason_code,**fields):
    return Event(trace_id=trace_id,event_id=str(uuid4()),timestamp=datetime.now(timezone.utc).isoformat(),
                 event_type=event_type,reason_code=reason_code,**fields)
def emit(event:Event):
    print(event.model_dump_json(exclude_none=True),flush=True)
