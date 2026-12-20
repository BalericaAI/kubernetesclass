"""Strict, bounded, allowlisted observations. No raw messages or commands."""
from __future__ import annotations
import hashlib,json
from datetime import datetime,timezone
from typing import Annotated,Literal
from uuid import UUID,uuid5,NAMESPACE_URL
from pydantic import BaseModel,ConfigDict,Field,StringConstraints,field_validator,model_validator
from pep.telemetry import Event as PepEvent
from pep.schemas import BackendReceipt,CanonicalUUID,Revision,strict_json

Origin=Literal["live","accepted","synthetic"]
Ref=Annotated[str,StringConstraints(pattern=r"^[A-Za-z0-9_.:-]{1,180}$",max_length=180)]
Hex=Annotated[str,StringConstraints(pattern=r"^[a-f0-9]{64}$",max_length=64)]
Principal=Literal["chewbacca","darth-malgus","hk-47","chopper"]
Resource=Literal["falcon","lindworm"]
Operation=Literal["read","status","write","restart","delete"]
class Strict(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True,frozen=True)
def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)
def digest(value):return hashlib.sha256(canonical(value).encode()).hexdigest()
def utcnow():return datetime.now(timezone.utc).isoformat()
def timestamp(s):
    if type(s) is not str or len(s)>40 or "T" not in s:raise ValueError("Timestamp invalid")
    t=datetime.fromisoformat(s.replace("Z","+00:00"))
    if t.tzinfo is None or t.utcoffset()!=timezone.utc.utcoffset(t):raise ValueError("UTC required")
    return t
def uuid_for(*parts):return str(uuid5(NAMESPACE_URL,"gate11:"+":".join(parts)))
class Pep(Strict):
    kind:Literal["pep"]="pep"
    event:PepEvent
    @model_validator(mode="after")
    def valid(self):
        e=self.event;timestamp(e.timestamp)
        if e.principal is not None and e.principal not in ("chewbacca","darth-malgus","hk-47","chopper"):raise ValueError("Principal not approved")
        if e.event_type=="authorization_decision":
            if not (e.principal and e.resource and e.operation) or e.execution_outcome is not None or e.backend_event_id is not None:raise ValueError("Invalid decision fields")
            expected={"allow":("explicit_allow",None,True),"deny":("scope_denied",403,True),"indeterminate":("policy_unavailable",503,False)}
            if e.decision not in expected or (e.reason_code,e.http_status,e.policy_revision is not None)!=expected[e.decision]:raise ValueError("Decision semantics invalid")
        elif e.event_type=="execution_outcome":
            if not (e.principal and e.resource and e.operation and e.policy_revision) or e.decision is not None:raise ValueError("Invalid outcome fields")
            if e.execution_outcome=="success":
                if (e.reason_code,e.http_status)!=("backend_success",200) or not e.backend_event_id:raise ValueError("Invalid success")
            elif e.execution_outcome!="unknown" or (e.reason_code,e.http_status) not in (("backend_timeout",504),("backend_failed",502)) or e.backend_event_id is not None:raise ValueError("Invalid unknown outcome")
        elif e.decision is not None or e.execution_outcome is not None or e.backend_event_id is not None or e.policy_revision is not None or e.http_status not in (400,401,404,405,408,413,503):raise ValueError("Invalid rejection")
        return self
class Receipt(Strict):
    kind:Literal["receipt"]="receipt"
    event:BackendReceipt
class Probe(Strict):
    kind:Literal["probe"]="probe"
    code:Literal["spoof_denied","network_blocked","policy_unavailable","network_reachable"]
    case_id:Ref
    trace_id:CanonicalUUID|None=None
    principal:Principal|None=None
    resource:Literal["pep","opa","falcon","lindworm"]|None=None
    source_role:Literal["chopper","rogue-ops","falcon","lindworm","edge","gate08-probe"]|None=None
    status:Literal[401,403,503]|None=None
    @model_validator(mode="after")
    def shape(self):
        if self.code in ("network_blocked","network_reachable"):
            if self.trace_id is not None or self.status is not None or self.principal is not None or self.source_role not in ("chopper","rogue-ops","falcon","lindworm") or self.resource is None:raise ValueError("Network test does not have application trace")
        elif self.code=="spoof_denied":
            if self.source_role!="edge" or self.status not in (401,403) or self.resource not in ("falcon","lindworm") or (self.status==403 and (self.trace_id is None or self.principal is None)) or (self.status==401 and self.trace_id is not None):raise ValueError("Invalid spoof result")
        elif self.status!=503 or self.source_role!="gate08-probe" or self.trace_id is None or self.principal is None or self.resource not in ("falcon","lindworm"):raise ValueError("Invalid outage result")
        return self
class RevisionCheck(Strict):
    kind:Literal["revision"]="revision"
    expected:Revision
    observed:Revision
class Observation(Strict):
    schema_version:Literal["1"]="1"
    event_id:CanonicalUUID
    observed_at:str
    origin:Origin
    source_ref:Ref
    source_sha256:Hex|None=None
    payload:Annotated[Pep|Receipt|Probe|RevisionCheck,Field(discriminator="kind")]
    @field_validator("observed_at")
    @classmethod
    def time(cls,v):timestamp(v);return v
    @model_validator(mode="after")
    def provenance(self):
        p=self.payload
        if self.origin=="live":
            if not isinstance(p,(Pep,Receipt)) or self.source_sha256 is not None:raise ValueError("Live evidence must be workload event")
            if str(UUID(self.source_ref))!=self.source_ref:raise ValueError("Live source must be Pod UID")
            if isinstance(p,Receipt) and p.event.backend_instance!=self.source_ref:raise ValueError("Receipt source mismatch")
        elif self.origin=="accepted":
            if self.source_sha256 is None or not isinstance(p,Probe):raise ValueError("Accepted proof needs source digest")
        elif self.source_sha256 is not None:raise ValueError("Synthetic fixture cannot claim prior digest")
        if isinstance(p,(Pep,Receipt)) and (p.event.event_id!=self.event_id or p.event.timestamp!=self.observed_at):raise ValueError("Event envelope mismatch")
        return self
    @property
    def trace(self):
        if isinstance(self.payload,(Pep,Receipt)):return self.payload.event.trace_id
        return self.payload.trace_id if isinstance(self.payload,Probe) else None
    @property
    def hash(self):return digest(self.model_dump(mode="json"))
class Target(Strict):
    role:Literal["pep","falcon","lindworm"]
    namespace:Literal["ops","falcon","lindworm"]
    pod:Annotated[str,StringConstraints(pattern=r"^[a-z0-9][a-z0-9.-]{0,252}$",max_length=253)]
    uid:CanonicalUUID
    container:Literal["pep","kingdoms"]
    @model_validator(mode="after")
    def shape(self):
        if (self.namespace,self.container)!=({"pep":("ops","pep"),"falcon":("falcon","kingdoms"),"lindworm":("lindworm","kingdoms")}[self.role]):raise ValueError("Unexpected target")
        return self
class Config(Strict):
    lab_id:Ref
    approved_revision:Revision
    live_since:str
    poll_seconds:Literal[15]
    targets:Annotated[list[Target],Field(min_length=3,max_length=3)]
    accepted:Annotated[list[Observation],Field(max_length=60)]
    @model_validator(mode="after")
    def shape(self):
        timestamp(self.live_since)
        if {x.role for x in self.targets}!={"pep","falcon","lindworm"} or len({x.uid for x in self.targets})!=3 or any(x.origin!="accepted" for x in self.accepted):raise ValueError("Invalid target or evidence scope")
        return self
def parse_live(line,target,since):
    # Kubernetes logs contain ordinary startup lines too. Never keep raw line.
    if not line.lstrip().startswith("{"):return None
    if len(line.encode())>8192:raise ValueError("Oversize structured log")
    obj=strict_json(line.encode(),8192)
    if target.role=="pep":
        e=PepEvent.model_validate(obj,strict=True);payload=Pep(event=e)
    else:
        e=BackendReceipt.model_validate(obj,strict=True)
        if e.resource!=target.role:raise ValueError("Wrong backend role")
        payload=Receipt(event=e)
    if timestamp(e.timestamp)<timestamp(since):return None
    if (timestamp(e.timestamp)-datetime.now(timezone.utc)).total_seconds()>60:raise ValueError("Future event")
    return Observation(event_id=e.event_id,observed_at=e.timestamp,origin="live",source_ref=target.uid,payload=payload)
