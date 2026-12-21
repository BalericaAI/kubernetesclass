"""Bounded credential-free TCP checks; never send payloads to protected services."""
import concurrent.futures, ipaddress, json, os, socket, sys, time
from datetime import datetime,timezone
from pathlib import Path
def emit(event,**kw):print(json.dumps({"event":event,"at":datetime.now(timezone.utc).isoformat(),**kw},separators=(",",":")),flush=True)
def connect(ip,port):
    start=time.monotonic()
    try:
        # Numeric IP prevents DNS failures from looking like isolation.
        ipaddress.IPv4Address(ip)
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
            s.settimeout(2.5);s.connect((ip,port))
        res="connected"
    except TimeoutError:res="timeout"
    except ConnectionRefusedError:res="refused"
    except OSError:res="error"
    return {"result":res,"elapsed_ms":round((time.monotonic()-start)*1000)}
def endpoints(plan):
    paths=[(t,kind,x[kind+"_ip"],x[kind+"_port"]) for t,x in plan["targets"].items() for kind in ("service","pod")]
    # Fixed controlled Google API VIP and canonical metadata endpoint. No arbitrary Internet addresses.
    paths += [("google-api","vip",plan["google_api_ip"],443),("metadata","vip","169.254.169.254",80)]
    return paths
def vertex_check(plan):
    try:
        from google import genai
        from google.genai import types
        import google.auth
        from google.auth.compute_engine import Credentials
        # Explicit API host DNS must resolve only within the configured Google API VIP.
        loc=os.environ["VERTEX_LOCATION"]
        host="aiplatform.googleapis.com" if loc=="global" else loc+"-aiplatform.googleapis.com"
        ips={r[4][0] for r in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)}
        cidr=ipaddress.ip_network(os.environ["API_CIDR"])
        if not ips or not all(ipaddress.ip_address(ip) in cidr for ip in ips):return False,"api_dns_outside_vip"
        if any(os.environ.get(k) for k in ("GOOGLE_APPLICATION_CREDENTIALS","GOOGLE_API_KEY","GEMINI_API_KEY","HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy")):return False,"unexpected_credential_or_proxy"
        cred,_=google.auth.default()
        if not isinstance(cred,Credentials):return False,"not_metadata_ADC"
        cli=genai.Client(vertexai=True,project=os.environ["GCP_PROJECT"],location=loc,credentials=cred,
            http_options=types.HttpOptions(api_version="v1",base_url="https://"+host,timeout=25000))
        reply=cli.models.generate_content(model=os.environ["VERTEX_MODEL_ID"],contents="Reply with one short greeting for the security connectivity lab.",
                   config=types.GenerateContentConfig(max_output_tokens=128,temperature=0))
        return bool(reply.text and reply.text.strip()),"metadata_ADC_nonempty_response"
    except Exception as e:return False,type(e).__name__
def run(source,run_id,mode):
    plan=json.loads(Path("/targets/targets.json").read_bytes())
    common={"source":source,"run_id":run_id,"mode":mode}
    paths=endpoints(plan)
    # Two independent TCP connection attempts per path. Source pods never listen or serve requests.
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        for rnd in (1,2):
            fut={ex.submit(connect,ip,pt):(t,k,ip,pt) for t,k,ip,pt in paths}
            for f in concurrent.futures.as_completed(fut):
                t,k,ip,pt=fut[f]
                emit("tcp_probe",**common,target=t,kind=k,ip=ip,port=pt,round=rnd,**f.result())
    # DNS positive check only where the policy grants DNS. DNS layer is not a complete egress control.
    if source in ("agent","gateway","mcp"):
        target={"agent":"gateway","gateway":"mcp","mcp":"pki"}[source];x=plan["targets"][target]
        addresses={r[4][0] for r in socket.getaddrinfo(x["fqdn"],x["service_port"],type=socket.SOCK_STREAM)}
        good=addresses=={x["service_ip"]}
        emit("dns_probe",**common,target=target,status="PASS" if good else "FAIL")
        if not good:return 1
    if source=="vertex":
        passed,detail=vertex_check(plan)
        emit("vertex_probe",**common,status="PASS" if passed else "FAIL",detail=detail)
        if not passed:return 1
    emit("probe_complete",**common,status="RECORDED")
    return 0
if __name__=="__main__":
    try:sys.exit(run(*sys.argv[1:]))
    except Exception as ex:
        emit("probe_error",error=type(ex).__name__);sys.exit(1)
