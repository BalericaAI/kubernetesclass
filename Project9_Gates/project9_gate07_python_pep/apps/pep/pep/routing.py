"""Immutable reviewed mapping. No proxy URL or downstream method comes from a caller."""
from pathlib import Path
from types import MappingProxyType
from .schemas import RouteDocument,Route,strict_json,ContractError

METHODS={"read":"GET","status":"GET","write":"POST","restart":"POST","delete":"DELETE"}
BACKENDS={"falcon":("falcon-service",12000),"lindworm":("lindworm-service",3653)}
class RequestRejected(Exception):
    def __init__(self,status,code):
        self.status=status; self.code=code

def load_routes(path:Path):
    with path.open("rb") as f: raw=f.read(65537)
    doc=RouteDocument.model_validate(strict_json(raw,65536),strict=True)
    expected={(m,f"/{r}/{o}"):Route(method=m,path=f"/{r}/{o}",resource=r,operation=o,
                                   backend_service=s,backend_port=p,backend_path=f"/{o}")
              for r,(s,p) in BACKENDS.items() for o,m in METHODS.items()}
    actual={(r.method,r.path):r for r in doc.routes}
    if actual!=expected: raise ContractError("Route contract differs from approved fixed mapping")
    return MappingProxyType(actual)

def match_route(routes,method,path,raw_path,query):
    # ASGI raw path is required: reject all encoded/ambiguous variants even if
    # the framework decoded them to a valid route. A proxy that normalizes
    # before arrival must be independently constrained and tested in Gate 09.
    if type(raw_path) is not bytes or len(raw_path)>128 or not path.isascii() or raw_path!=path.encode("ascii") or b"%" in raw_path or b"\\" in raw_path or b"//" in raw_path or any(x in raw_path.split(b"/") for x in (b".",b"..")):
        raise RequestRejected(400,"invalid_path")
    if query: raise RequestRejected(400,"unexpected_query")
    if (method,path) in routes: return routes[method,path]
    if any(p==path for _,p in routes): raise RequestRejected(405,"method_not_allowed")
    raise RequestRejected(404,"route_not_found")
