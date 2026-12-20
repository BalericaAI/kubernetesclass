"""Strict data contracts. No caller-supplied identity, role, URL or action payload."""
from __future__ import annotations
from datetime import datetime, timezone
from typing import Annotated, Literal
from uuid import UUID
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, StrictBool, field_validator, model_validator
import json

Principal=Annotated[str,StringConstraints(strict=True,pattern=r"^[a-z][a-z0-9-]{0,62}$",max_length=63)]
Resource=Literal["falcon","lindworm"]
Operation=Literal["read","status","write","restart","delete"]
Method=Literal["GET","POST","DELETE"]
Revision=Annotated[str,StringConstraints(strict=True,pattern=r"^sha256:[0-9a-f]{64}$",max_length=71)]
CanonicalUUID=Annotated[str,StringConstraints(strict=True,pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",max_length=36)]
class ContractError(ValueError): pass
class StrictModel(BaseModel):
    model_config=ConfigDict(strict=True,extra="forbid",frozen=True)

class Identity(StrictModel):
    principal: Principal
    consumer_id: CanonicalUUID

class PolicyInput(StrictModel):
    schema_version: Literal["1"]
    trace_id: CanonicalUUID
    principal: Principal
    resource: Resource
    operation: Operation
    method: Method
    @model_validator(mode="after")
    def method_matches(self):
        if self.method!={"read":"GET","status":"GET","write":"POST","restart":"POST","delete":"DELETE"}[self.operation]:
            raise ValueError("Method mismatch")
        return self

class OPAResult(StrictModel):
    result: StrictBool

class Route(StrictModel):
    method: Method
    path: str
    resource: Resource
    operation: Operation
    backend_service: Literal["falcon-service","lindworm-service"]
    backend_port: Literal[12000,3653]
    backend_path: str

class RouteDocument(StrictModel):
    schema_version: Literal["1"]
    routes: Annotated[list[Route],Field(min_length=10,max_length=10)]

class BackendReceipt(StrictModel):
    schema_version: Literal["1"]
    event_id: CanonicalUUID
    trace_id: CanonicalUUID
    timestamp: str
    source: Literal["backend"]
    event_type: Literal["backend_execution"]
    resource: Resource
    operation: Operation
    backend_instance: CanonicalUUID
    execution_outcome: Literal["success"]
    simulated: StrictBool
    effect: Literal["none"]
    @field_validator("timestamp")
    @classmethod
    def timestamp_utc(cls,v):
        if len(v)>40 or "T" not in v:
            raise ValueError("Timestamp invalid")
        dt=datetime.fromisoformat(v.replace("Z","+00:00"))
        if dt.tzinfo is None or dt.utcoffset()!=timezone.utc.utcoffset(dt):
            raise ValueError("Expected UTC timestamp")
        return v
    @model_validator(mode="after")
    def simulation_matches(self):
        if self.simulated != (self.operation in {"write","restart","delete"}):
            raise ValueError("Simulation flag mismatch")
        return self

def unique_pairs(pairs):
    obj={}
    for k,v in pairs:
        if k in obj: raise ContractError("Duplicate JSON field")
        obj[k]=v
    return obj

def reject_constant(_): raise ContractError("Non-JSON constant")
def strict_json(raw:bytes,limit=8192):
    if type(raw) is not bytes or not 0<len(raw)<=limit:
        raise ContractError("Missing or excessive response")
    try:
        return json.loads(raw.decode("utf-8"),object_pairs_hook=unique_pairs,parse_constant=reject_constant)
    except (UnicodeError,ValueError,RecursionError,TypeError): raise ContractError("Invalid JSON") from None
