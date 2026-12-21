"""Actual MCP SDK client plus independent HTTP/connection checks."""
import asyncio
from datetime import timedelta
import json
import re
import socket
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from .contracts import INPUTS, parse_receipt
from .server import URL, PROTOCOL, SDK_VERSION

EXPECTED_CHECKS = {
    "initialize","stateless_transport","discover_exact_tools","published_strict_schemas",
    "status","service_discovery","read_both","write_and_read","isolated_lindworm",
    "simulated_restart","rejected_unknown","rejected_kingdom","rejected_extra",
    "rejected_oversize_note","rejected_bad_service","no_mutation_after_rejections",
    "restore_note","invalid_host","invalid_origin","malformed_json","oversize_body",
    "unsupported_protocol_header","direct_falcon_denied","direct_lindworm_denied","final_mcp_positive",
}

def require(condition):
    if not condition:
        raise ValueError("unexpected result")

def tcp_denied(host, port=8080):
    # DNS must succeed; a refusal/reset is not accepted as proof of policy drop.
    infos=socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("DNS did not resolve")
    for family, kind, proto, _, address in infos:
        with socket.socket(family,kind,proto) as sock:
            sock.settimeout(4)
            try:
                sock.connect(address)
            except TimeoutError:
                continue
            except OSError:
                return False
            return False
    return True

async def exercise(url=URL, network=True):
    report={"probe":"gate02-exercise","scope":"live" if network else "local",
            "sdk":SDK_VERSION,"protocol":None,"checks":{},"traces":[],"status":"FAIL"}
    checks=report["checks"]

    def check(name, value=True):
        checks[name]="PASS" if value else "FAIL"
        require(value)

    async with httpx.AsyncClient(timeout=httpx.Timeout(8,connect=3),trust_env=False,
                                 follow_redirects=False) as http:
        async with streamable_http_client(url,http_client=http,terminate_on_close=False) as (read,write,session_id):
            async with ClientSession(read,write,read_timeout_seconds=timedelta(seconds=8)) as session:
                init=await session.initialize()
                report["protocol"]=init.protocolVersion
                check("initialize",init.protocolVersion==PROTOCOL and init.serverInfo.name=="project10-kingdoms")
                check("stateless_transport",session_id() is None)
                listed=await session.list_tools()
                check("discover_exact_tools",len(listed.tools)==5 and {x.name for x in listed.tools}==set(INPUTS)
                      and listed.nextCursor is None)
                check("published_strict_schemas",all(x.inputSchema.get("additionalProperties") is False and
                      x.inputSchema==INPUTS[x.name].model_json_schema() and x.outputSchema for x in listed.tools))

                async def call(operation,arguments):
                    result=await session.call_tool(operation,arguments)
                    require(not result.isError and result.structuredContent is not None)
                    receipt=parse_receipt(result.structuredContent)
                    require(receipt.operation==operation and receipt.kingdom==arguments["kingdom"])
                    report["traces"].append({"request_id":receipt.request_id,"operation":operation,
                                             "kingdom":receipt.kingdom,"outcome":"success"})
                    return receipt.data

                async def reject(operation,arguments,code):
                    result=await session.call_tool(operation,arguments)
                    require(result.isError and len(result.content)==1)
                    match=re.fullmatch(code+r"; request_id=([0-9a-f-]{36})",getattr(result.content[0],"text",""))
                    require(match is not None)
                    report["traces"].append({"request_id":match.group(1),
                        "operation":operation if operation in INPUTS else "unknown",
                        "kingdom":"unknown","outcome":"rejected"})

                falcon={"kingdom":"falcon"}; lindworm={"kingdom":"lindworm"}
                a=await call("get_kingdom_status",falcon); b=await call("get_kingdom_status",lindworm)
                check("status",a.state==b.state=="healthy-simulation")
                services=await call("list_kingdom_services",falcon)
                check("service_discovery",set(services.services)=={"api","worker"})
                f=await call("read_kingdom_data",{**falcon,"key":"mission"})
                l=await call("read_kingdom_data",{**lindworm,"key":"mission"})
                check("read_both",f.value!=l.value)
                new="Falcon gate02 synthetic note"
                if f.value==new:new="Falcon alternate synthetic note"
                changed=await call("write_kingdom_data",{**falcon,"key":"mission","value":new})
                reread=await call("read_kingdom_data",{**falcon,"key":"mission"})
                check("write_and_read",changed.simulated and changed.writes==a.writes+1 and reread.value==new)
                l2=await call("read_kingdom_data",{**lindworm,"key":"mission"})
                check("isolated_lindworm",l2.value==l.value)
                restart=await call("request_kingdom_restart",{**falcon,"service":"worker"})
                check("simulated_restart",restart.simulated and restart.restart_requests==a.restart_requests+1)
                await reject("unknown_tool",falcon,"UNKNOWN_TOOL");check("rejected_unknown")
                await reject("get_kingdom_status",{"kingdom":"not-a-kingdom"},"INVALID_ARGUMENTS");check("rejected_kingdom")
                await reject("write_kingdom_data",{**falcon,"key":"mission","value":"unwanted","url":"http://invalid.invalid"},
                             "INVALID_ARGUMENTS");check("rejected_extra")
                await reject("write_kingdom_data",{**falcon,"key":"mission","value":"X"*97},"INVALID_ARGUMENTS")
                check("rejected_oversize_note")
                await reject("request_kingdom_restart",{**falcon,"service":"real-deployment"},"INVALID_ARGUMENTS")
                check("rejected_bad_service")
                after=await call("get_kingdom_status",falcon)
                l_after=await call("get_kingdom_status",lindworm)
                check("no_mutation_after_rejections",(after.writes,after.restart_requests)==(a.writes+1,a.restart_requests+1)
                      and (l_after.writes,l_after.restart_requests)==(b.writes,b.restart_requests))
                restored=await call("write_kingdom_data",{**falcon,"key":"mission","value":f.value})
                f2=await call("read_kingdom_data",{**falcon,"key":"mission"})
                check("restore_note",restored.simulated and f2.value==f.value)

                headers={"Accept":"application/json, text/event-stream","Content-Type":"application/json",
                         "MCP-Protocol-Version":PROTOCOL}
                ping={"jsonrpc":"2.0","id":90,"method":"ping"}
                r=await http.post(url,headers={**headers,"Host":"invalid.invalid"},json=ping)
                check("invalid_host",r.status_code in (403,421))
                r=await http.post(url,headers={**headers,"Origin":"http://invalid.invalid"},json=ping)
                check("invalid_origin",r.status_code==403)
                r=await http.post(url,headers=headers,content=b"{")
                check("malformed_json",r.status_code>=400 or ("error" in r.json()))
                r=await http.post(url,headers=headers,content=b"x"*17000)
                check("oversize_body",r.status_code==413)
                r=await http.post(url,headers={**headers,"MCP-Protocol-Version":"1900-01-01"},json=ping)
                check("unsupported_protocol_header",r.status_code==400)
                if network:
                    for name in ("falcon","lindworm"):
                        check(f"direct_{name}_denied",await asyncio.to_thread(
                            tcp_denied,f"{name}.p10-{name}.svc.cluster.local"))
                final=await call("get_kingdom_status",falcon)
                check("final_mcp_positive",final.state=="healthy-simulation")
    report["status"]="PASS"
    return report

def main(mode):
    try:
        if mode=="exercise":
            result=asyncio.run(asyncio.wait_for(exercise(),timeout=95))
        elif mode=="after":
            with httpx.Client(timeout=5,trust_env=False,follow_redirects=False) as client:
                r=client.get(URL.rsplit("/",1)[0]+"/healthz")
                ok=r.status_code==200 and r.json()=={"status":"ready","simulation":True,"protocol":PROTOCOL,"sdk":SDK_VERSION}
            result={"probe":"gate02-after","scope":"live","status":"PASS" if ok else "FAIL","detail":"MCP health response" if ok else "Unexpected response"}
        else:
            denied=tcp_denied("mcp-server.p10-mcp.svc.cluster.local")
            result={"probe":"gate02-denied-client","scope":"live","status":"PASS" if denied else "FAIL",
                    "check":"mcp_ingress_denied","detail":"TCP timeout" if denied else "Unexpected reachability or ambiguous failure"}
        print(json.dumps(result,separators=(",",":")),flush=True)
        return 0 if result["status"]=="PASS" else 1
    except Exception as exc:
        # No raw arguments, headers, tracebacks or backend data in evidence.
        print(json.dumps({"probe":"gate02-"+("denied-client" if mode=="denied" else mode),
                          "scope":"live","status":"FAIL","error":type(exc).__name__}),flush=True)
        return 1
