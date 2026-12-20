"""Strict IAM data boundary; no deployment or API access."""
from __future__ import annotations
import json
from pathlib import Path
from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

Principal = Annotated[str, StringConstraints(strict=True, pattern=r"^[a-z][a-z0-9-]{0,62}$", max_length=63)]
Kingdom = Literal["falcon", "lindworm"]
Role = Literal["operator", "auditor"]

class IAMData(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    schema_version: Literal["1"]
    data_version: Annotated[int, Field(strict=True, ge=1, le=1000000)]
    bindings: Annotated[dict[Principal, dict[Kingdom, Role]], Field(max_length=100)]

class IAMError(ValueError):
    pass

def unique_pairs(pairs):
    out={}
    for key,val in pairs:
        if key in out:
            raise IAMError("Duplicate JSON key")
        out[key]=val
    return out

def reject_constant(_):
    raise IAMError("Non-JSON numeric constant")

def parse_iam(raw: bytes) -> dict:
    if len(raw)>65536:
        raise IAMError("IAM document exceeds 64 KiB")
    try:
        obj=json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs, parse_constant=reject_constant)
        return IAMData.model_validate(obj, strict=True).model_dump(mode="json")
    except (UnicodeError, ValueError, TypeError, RecursionError, ValidationError):
        raise IAMError("IAM data rejected: invalid JSON, duplicate key, strict schema, role or scope") from None

def load_iam(path: Path) -> dict:
    with path.open("rb") as f:
        return parse_iam(f.read(65537))

def approved_sequence(base,revoked,restored):
    """Keep the teaching experiment scoped to one approved grant change."""
    if [item["data_version"] for item in (base,revoked,restored)] != [1,2,3]:
        raise IAMError("Expected reviewed increasing IAM versions 1, 2, 3")
    if set(base["bindings"])!={"chewbacca","darth-malgus","hk-47","chopper"}:
        raise IAMError("Unexpected baseline lab identity inventory")
    import copy
    expected=copy.deepcopy(base["bindings"])
    if expected.get("chopper",{}).get("lindworm")!="auditor":
        raise IAMError("Missing reviewed Chopper auditor binding")
    del expected["chopper"]["lindworm"]
    if revoked["bindings"]!=expected or restored["bindings"]!=base["bindings"]:
        raise IAMError("Revocation changes more than one scoped grant or restoration differs")
