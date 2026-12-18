"""Strict receipt and health contracts; no user-defined action or target."""
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

Resource = Literal["falcon", "lindworm"]
Operation = Literal["read", "status", "write", "restart", "delete"]


class Health(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    resource: Resource
    status: Literal["ok", "ready"]


class Receipt(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_version: Literal["1"] = "1"
    event_id: UUID
    trace_id: UUID
    timestamp: datetime
    source: Literal["backend"] = "backend"
    event_type: Literal["backend_execution"] = "backend_execution"
    resource: Resource
    operation: Operation
    backend_instance: UUID
    execution_outcome: Literal["success"] = "success"
    simulated: bool
    effect: Literal["none"] = "none"
