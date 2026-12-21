"""Read-only in-pod test for OPA's own authenticated API; no tool dispatch."""
import json,uuid
from pathlib import Path
import asyncio,httpx
from policy_contracts import Catalog,PolicyInput,PDP,OPA_URL
from oauth_contracts import tls
async def run():
    public=Path("/public");cat=Catalog.model_validate_json((public/"catalog.json").read_bytes()).checked()
    principal=next(p for p in cat.principals if p.client_id=="p10-agent")
    query,_=PolicyInput.from_call(str(uuid.uuid4()),principal,"get_kingdom_status",{"kingdom":"falcon"})
    pdp=PDP.from_files(public,"/pdp-client/tls.crt","/pdp-client/tls.key")
    if await pdp.evaluate(query)!=(True,"explicit_grant"):raise ValueError("PDP positive probe")
    # A read-only API call proves management/discovery is not granted.
    root=OPA_URL.split("/v1/")[0]
    async with httpx.AsyncClient(verify=pdp.ctx,trust_env=False,follow_redirects=False,timeout=4) as client:
        r=await client.get(root+"/v1/policies")
        if r.status_code not in (401,403):raise ValueError("OPA management read exposed")
    # Same network path, no client cert. Must not be accepted by TLS-authenticated API.
    try:
        async with httpx.AsyncClient(verify=tls(public/"root.crt"),trust_env=False,follow_redirects=False,timeout=4) as client:
            r=await client.post(OPA_URL,json={"input":query.model_dump()})
            if r.status_code not in (401,403):raise ValueError("OPA no-cert accepted")
    except (httpx.ConnectError,httpx.ReadError):
        # First positive demonstrates current service reachable; not treated as proof of TLS alert detail.
        pass
    return {"probe":"gate07-pdp-api","status":"PASS","revision":cat.revision}
if __name__=="__main__":
    try:print(json.dumps(asyncio.run(run())))
    except Exception as exc:
        print(json.dumps({"probe":"gate07-pdp-api","status":"FAIL","error":type(exc).__name__}))
        raise SystemExit(1) from None
