"""Stable, closed interservice contracts; the model never supplies measured facts."""
from __future__ import annotations
from typing import Literal,Annotated
from pydantic import BaseModel, ConfigDict, Field, model_validator
import hashlib,json

Hex=Annotated[str,Field(pattern=r"^[a-f0-9]{64}$")]
Role=Literal["certificate","gateway","mcp","risk","remediation"]
ROLES=("certificate","gateway","mcp","risk","remediation")
Signal=Literal["fixture_pass","fixture_denials","fixture_dispatches","live_gateway_requests","live_policy_decisions","live_receipts","live_tcp_observations","live_denied_dispatches","unverified_threats","tls_rejections","oauth_rejections","policy_denials","pdp_unavailable","unexpected_dispatch","fixture_edge_denials","fixture_crl_denials","fixture_oauth_denials","fixture_policy_denials"]
SIGNALS=("fixture_pass","fixture_denials","fixture_dispatches","live_gateway_requests","live_policy_decisions","live_receipts","live_tcp_observations","live_denied_dispatches","unverified_threats","tls_rejections","oauth_rejections","policy_denials","pdp_unavailable","unexpected_dispatch","fixture_edge_denials","fixture_crl_denials","fixture_oauth_denials","fixture_policy_denials")
Scope=Literal["fixture","live_assessment","residual","synthetic_incident"]
class Strict(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True,frozen=True)
class Fact(Strict):
    id: str=Field(pattern=r"^E[0-9]{2}$")
    signal: Signal
    count: int=Field(ge=0,le=100000)
    scope: Scope
class Evidence(Strict):
    schema_version:Literal["1"]="1"
    source:Literal["gate10_live_assessment","synthetic_incident"]
    source_sha256:Hex
    gate09_sha256:Hex|None=None
    gate10_config_sha256:Hex|None=None
    threat_register_sha256:Hex|None=None
    source_verdict:Literal["PASS","TEST_ONLY"]
    facts:list[Fact]=Field(min_length=1,max_length=14)
    @model_validator(mode="after")
    def validate_facts(self):
        expected_live={"fixture_pass":29,"fixture_denials":27,"fixture_dispatches":2,
                       "live_gateway_requests":12,"live_policy_decisions":8,"live_receipts":4,
                       "live_tcp_observations":32,"live_denied_dispatches":0,
                       "fixture_edge_denials":11,"fixture_crl_denials":4,"fixture_oauth_denials":6,"fixture_policy_denials":10}
        synthetic={"tls_rejections","oauth_rejections","policy_denials","pdp_unavailable","unexpected_dispatch"}
        result={f.signal:f.count for f in self.facts}
        if len(result)!=len(self.facts) or len({f.id for f in self.facts})!=len(self.facts):raise ValueError("duplicate fact")
        for f in self.facts:
            if f.id!=f"E{SIGNALS.index(f.signal)+1:02d}":raise ValueError("fact ID does not match signal")
            scope="fixture" if f.signal.startswith("fixture_") else "live_assessment" if f.signal.startswith("live_") else "residual" if f.signal=="unverified_threats" else "synthetic_incident"
            if f.scope!=scope:raise ValueError("scope mismatch")
        if self.source=="gate10_live_assessment":
            if self.source_verdict!="PASS" or not all((self.gate09_sha256,self.gate10_config_sha256,self.threat_register_sha256)):raise ValueError("unlinked live evidence")
            if set(result)!=set(expected_live)|{"unverified_threats"} or any(result[k]!=v for k,v in expected_live.items()) or not 0<=result["unverified_threats"]<=15:raise ValueError("unexpected Gate10 evidence")
        elif self.source_verdict!="TEST_ONLY" or any((self.gate09_sha256,self.gate10_config_sha256,self.threat_register_sha256)) or set(result)!=synthetic:raise ValueError("invalid synthetic evidence")
        return self
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(v):return hashlib.sha256(canonical(v)).hexdigest()
def evidence_hash(e:Evidence):return digest(e.model_dump(mode="json"))
class ProviderConfig(Strict):
    provider:Literal["mock","vertex","bedrock"]
    cloud:Literal["local","gcp","aws"]
    model_id:str=Field(min_length=1,max_length=200,pattern=r"^[A-Za-z0-9_./:-]+$")
    project:str|None=Field(default=None,pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
    location:str|None=Field(default=None,pattern=r"^[a-z][a-z0-9-]+$")
    api_cidr:Literal["199.36.153.8/30","199.36.153.4/30"]|None=None
    fallback_enabled:Literal[False]=False
    @model_validator(mode="after")
    def route(self):
        if self.provider=="vertex":
            if self.cloud!="gcp" or not self.model_id.startswith("gemini-") or not self.project or not self.location or not self.api_cidr:raise ValueError("Explicit Vertex/GCP profile required")
        elif self.provider=="bedrock":
            if self.cloud!="aws" or not self.location or "anthropic.claude-" not in self.model_id or self.project or self.api_cidr:raise ValueError("Explicit Bedrock/AWS Claude profile required")
        elif self.cloud!="local" or self.model_id!="fixture" or any((self.project,self.location,self.api_cidr)):raise ValueError("Mock is local only")
        return self
class RunSpec(Strict):
    run_id:str=Field(pattern=r"^[a-f0-9]{12}$")
    evidence:Evidence
    provider:ProviderConfig
    @model_validator(mode="after")
    def scope(self):
        if self.provider.provider!="mock" and self.evidence.source!="gate10_live_assessment":raise ValueError("Cloud model requires accepted Gate10 live evidence")
        return self
    @property
    def binding(self):return digest(self.model_dump(mode="json"))
class Choice(Strict):
    code:str=Field(pattern=r"^[a-z][a-z_]{2,45}$")
    evidence_ids:list[str]=Field(min_length=1,max_length=6)
    @model_validator(mode="after")
    def ids(self):
        if any(not __import__("re").fullmatch(r"E\d{2}",x) for x in self.evidence_ids) or len(set(self.evidence_ids))!=len(self.evidence_ids):raise ValueError("invalid citations")
        return self
class ModelSelection(Strict):
    choices:list[Choice]=Field(min_length=1,max_length=2)
    @model_validator(mode="after")
    def unique(self):
        if len({c.code for c in self.choices})!=len(self.choices):raise ValueError("duplicate selection")
        return self
class Assessment(Strict):
    role:Role
    status:Literal["ok","provider_unavailable","invalid_output","interrupted","framework_failure"]
    choices:list[Choice]=Field(max_length=2)
    @model_validator(mode="after")
    def check(self):
        if (self.status=="ok")!=bool(self.choices):raise ValueError("assessment status/choices mismatch")
        return self
class Report(Strict):
    run_id:str=Field(pattern=r"^[a-f0-9]{12}$")
    binding:Hex
    evidence_sha256:Hex
    source:Literal["gate10_live_assessment","synthetic_incident"]
    source_verdict:Literal["PASS","TEST_ONLY"]
    provider:Literal["mock","vertex","bedrock"]
    model_id:str
    severity:Literal["CRITICAL","HIGH","MEDIUM","REVIEW"]
    assessments:list[Assessment]=Field(min_length=5,max_length=5)
    provider_attempts:int=Field(ge=0,le=5)
    status:Literal["AWAITING_REVIEW","ACKNOWLEDGED","REJECTED","DEGRADED"]
    execution_authorized:Literal[False]=False
    @model_validator(mode="after")
    def verify(self):
        if tuple(x.role for x in self.assessments)!=ROLES:raise ValueError("agent inventory mismatch")
        complete=all(x.status=="ok" for x in self.assessments)
        if (self.status=="DEGRADED")==complete:raise ValueError("status mismatch")
        if complete and self.provider_attempts!=5:raise ValueError("expected five attempts")
        return self
