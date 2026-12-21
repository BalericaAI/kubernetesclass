"""Strict, cloud-independent contracts; no permissions inferred from a model."""
from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

Kingdom = Literal["falcon", "lindworm"]
Service = Literal["api", "worker"]
NoteKey = Literal["mission", "cargo"]
Note = Annotated[str, Field(min_length=1, max_length=96, pattern=r"^[A-Za-z0-9 .,_-]+$")]
RequestID = Annotated[str, Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")]
Operation = Literal["get_kingdom_status", "list_kingdom_services", "read_kingdom_data",
                    "write_kingdom_data", "request_kingdom_restart"]
Counter = Annotated[int, Field(ge=0)]

class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

class KingdomArgs(Strict):
    kingdom: Kingdom

class ReadArgs(KingdomArgs):
    key: NoteKey

class WriteArgs(ReadArgs):
    value: Note

class RestartArgs(KingdomArgs):
    service: Service

class StatusData(Strict):
    state: Literal["healthy-simulation"]
    restart_requests: Counter
    writes: Counter

class ServicesData(Strict):
    services: list[Service]

class ReadData(Strict):
    key: NoteKey
    value: Note

class WriteData(ReadData):
    simulated: Literal[True]
    writes: Counter

class RestartData(Strict):
    service: Service
    simulated: Literal[True]
    restart_requests: Counter

INPUTS = {
    "get_kingdom_status": KingdomArgs,
    "list_kingdom_services": KingdomArgs,
    "read_kingdom_data": ReadArgs,
    "write_kingdom_data": WriteArgs,
    "request_kingdom_restart": RestartArgs,
}
OUTPUTS = {
    "get_kingdom_status": StatusData,
    "list_kingdom_services": ServicesData,
    "read_kingdom_data": ReadData,
    "write_kingdom_data": WriteData,
    "request_kingdom_restart": RestartData,
}
DESCRIPTIONS = {
    "get_kingdom_status": "Return synthetic state and operation counters.",
    "list_kingdom_services": "List fixed simulated application services.",
    "read_kingdom_data": "Read one synthetic mission or cargo note.",
    "write_kingdom_data": "Change one in-memory synthetic note only.",
    "request_kingdom_restart": "Increment a simulated restart counter only; never restart a real service.",
}

class BackendRequest(Strict):
    request_id: RequestID
    operation: Operation
    arguments: dict

class Receipt(Strict):
    request_id: RequestID
    kingdom: Kingdom
    operation: Operation
    data: StatusData | ServicesData | ReadData | WriteData | RestartData

    @model_validator(mode="after")
    def match_operation(self):
        if type(self.data) is not OUTPUTS[self.operation]:
            raise ValueError("Result type does not match operation")
        return self

def parse_arguments(operation: str, arguments: dict) -> KingdomArgs:
    if operation not in INPUTS:
        raise ValueError("unknown_tool")
    return INPUTS[operation].model_validate(arguments)

def parse_receipt(value: dict) -> Receipt:
    # Validate operation-specific output even when union variants share fields.
    if not isinstance(value, dict) or value.get("operation") not in OUTPUTS:
        raise ValueError("invalid receipt")
    return Receipt.model_validate({**value, "data": OUTPUTS[value["operation"]].model_validate(value.get("data"))})
