"""Stable assurance contracts. A check is evidence, not an authorization."""
from typing import Literal, Annotated
from pydantic import BaseModel, ConfigDict, Field
Status = Literal["PASS", "FAIL", "INCONCLUSIVE"]
Phase = Literal["offline", "preflight", "isolation", "final"]

class Check(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    check_id: Annotated[str, Field(pattern=r"^G12-[0-9]{2}$")]
    title: str
    invariants: list[int]
    status: Status
    detail: str
    samples_planned: Annotated[int, Field(ge=0)] = 0
    samples_observed: Annotated[int, Field(ge=0)] = 0

# IDs are stable. All listed checks are mandatory for their specific phase.
SPEC = {
    "G12-01": ("Accepted chain and reviewed configuration", [1, 9]),
    "G12-02": ("Full local regression suite; no skipped tests", [1, 4, 5, 6, 9]),
    "G12-03": ("Exact approved OPA CLI and release regression", [4, 6, 9]),
    "G12-04": ("Approved context, GKE identity and namespace scope", [1]),
    "G12-05": ("Exact live workloads, routes, policies and revision", [1, 2, 3, 4, 8, 9]),
    "G12-06": ("Observer identity, read-only RBAC and evidence continuity", [9, 10]),
    "G12-07": ("Authenticated operations, negative cases and independent receipts", [2, 3, 4, 5, 7]),
    "G12-08": ("Direct PEP plaintext and missing-client-cert rejection", [3, 5, 8]),
    "G12-09": ("DNS and scoped OPA management endpoint denials", [1, 8]),
    "G12-10": ("Fresh CNI isolation matrix and positive controls", [8]),
    "G12-11": ("Observer trace reconstruction and current snapshot", [7, 9]),
    "G12-12": ("Protected runtime and observer stable after exercise", [1, 8, 9, 10]),
    "G12-13": ("Probe cleanup, observer replacement and retained checksums", [10]),
    "G12-14": ("Previously accepted PDP outage and recovery evidence", [6, 10]),
}
REQUIRED = {
    "offline": ("G12-02", "G12-03"),
    "preflight": tuple(f"G12-{n:02}" for n in (*range(1,10),11,12,14)),
    "isolation": tuple(f"G12-{n:02}" for n in (*range(1,13),14)),
    "final": tuple(f"G12-{n:02}" for n in (*range(1,10),11,12,13,14)),
}
def planned_static(phase, ident):
    return {"G12-03":1,"G12-07":40 if phase=="isolation" else 58,"G12-08":2,
            "G12-09":9,"G12-10":20,"G12-11":40 if phase=="isolation" else 45,"G12-14":8}.get(ident,0)

def overall(phase, checks):
    ids=[x.check_id for x in checks]
    expected=set(REQUIRED[phase])
    if len(ids)!=len(set(ids)) or set(ids)!=expected:
        return "INCONCLUSIVE"
    if any(x.status=="FAIL" for x in checks):
        return "FAIL"
    if any(x.status!="PASS" or x.samples_observed!=x.samples_planned or
           (planned_static(phase,x.check_id) and x.samples_planned!=planned_static(phase,x.check_id)) or
           (x.check_id in ("G12-02","G12-13") and x.samples_planned==0) for x in checks):
        return "INCONCLUSIVE"
    return "PASS"

INVARIANTS = [
    "Approved lab context, dependencies and deployment integrity",
    "Known authenticated identity at edge",
    "Trusted identity propagation and spoof rejection",
    "Default-deny and scoped data-driven authorization",
    "Strict schemas, allowlisted routing and no dispatch after deny",
    "PDP outage or malformed response fails closed without mutation retry",
    "Matched independent backend receipt and trace",
    "Network and API bypass protection",
    "Sanitized correlation, revision tracking and evidence integrity",
    "Controlled recovery, cleanup and reproducible report",
]
