"""Actual Gate02 MCP client over strict TLS and bounded negative probes."""
import asyncio
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
import http.client
import json
import logging
import re
import socket
import ssl
import sys
import uuid
from importlib.metadata import version
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from p10_mcp.contracts import INPUTS,parse_receipt
from gateway_contracts import *

TRUST=Path("/trust")
FRESH=Path("/client")
OLD=Path("/expired")
RAW_CASES={"trusted-transport","no-certificate","untrusted-issuer","expired-certificate",
           "spoofed-header-no-certificate","wrong-server-hostname","tls12-rejected","wrong-host-header","non-browser-origin"}
CASE_NAMES=RAW_CASES|{"sdk-tools","direct-mcp-denied"}

def tls_context(root,cert=None,key=None,min_version=ssl.TLSVersion.TLSv1_3,max_version=ssl.TLSVersion.TLSv1_3):
    ctx=ssl.create_default_context(cafile=str(root))
    ctx.minimum_version=min_version;ctx.maximum_version=max_version
    if cert:ctx.load_cert_chain(str(cert),str(key))
    return ctx

def raw_request(ctx,probe_id,expected_gateway_hash,host=GATEWAY,port=443,
                sni=GATEWAY,header_host=GATEWAY,extra=None):
    # No redirects, no disabling hostname verification, no credentials in logs.
    body=json.dumps({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":PROTOCOL,"capabilities":{},"clientInfo":{"name":"gate04","version":"1"}}}).encode()
    headers={"Host":header_host,"Accept":"application/json, text/event-stream",
             "Content-Type":"application/json","MCP-Protocol-Version":PROTOCOL,
             "X-P10-Probe-ID":probe_id,"Connection":"close","Content-Length":str(len(body)),**(extra or {})}
    request=("POST /mcp HTTP/1.1\r\n"+"\r\n".join(f"{k}: {v}" for k,v in headers.items())+"\r\n\r\n").encode()+body
    result={"probe_id":probe_id,"kind":"INCONCLUSIVE","peer_sha256":None,"tls":None}
    try:
        with socket.create_connection((host,port),timeout=5) as raw:
            with ctx.wrap_socket(raw,server_hostname=sni) as conn:
                conn.settimeout(6)
                peer=x509.load_der_x509_certificate(conn.getpeercert(binary_form=True))
                result["peer_sha256"]=fingerprint(peer);result["tls"]=conn.version()
                require(result["peer_sha256"]==expected_gateway_hash,"Unexpected gateway cert")
                conn.sendall(request)
                response=http.client.HTTPResponse(conn)
                response.begin()
                data=response.read(4096)
                try:
                    parsed=json.loads(data)
                    error=parsed.get("error") if isinstance(parsed,dict) else None
                    error=error if error in ("client_certificate_invalid","client_certificate_required") else None
                except (ValueError,TypeError):error=None
                request_id=response.getheader("X-P10-Gateway-Request-ID")
                require(request_id is not None and re.fullmatch(r"[a-f0-9]{32}",request_id),"Missing gateway-generated response ID")
                result.update(kind="HTTP",status=response.status,gateway_id=request_id,error=error)
    except ssl.SSLCertVerificationError as exc:
        result.update(kind="VERIFY_REJECT",verify_code=exc.verify_code)
    except ssl.SSLError as exc:
        # Fixed SSL library reason name, no exception text or peer data.
        reason=exc.reason if isinstance(exc.reason,str) and re.fullmatch(r"[A-Z0-9_]{1,96}",exc.reason) else "UNKNOWN"
        result.update(kind="TLS_REJECT",reason=reason)
    except (OSError,http.client.HTTPException,ValueError):
        pass
    return result

def acceptable(case,r,gateway_hash):
    kind=r.get("kind")
    if case=="wrong-server-hostname":
        return kind=="VERIFY_REJECT" and r.get("verify_code")==62
    if case=="tls12-rejected":
        return kind=="TLS_REJECT" and r.get("reason") in {"TLSV1_ALERT_PROTOCOL_VERSION","UNSUPPORTED_PROTOCOL"}
    if kind=="HTTP":
        if r.get("peer_sha256")!=gateway_hash or r.get("tls")!="TLSv1.3":return False
        status=r.get("status")
        if case=="trusted-transport":return status==200
        if case in ("no-certificate","spoofed-header-no-certificate"):
            return status==403 and r.get("error")=="client_certificate_required"
        if case in ("untrusted-issuer","expired-certificate"):
            return status==403 and r.get("error")=="client_certificate_invalid"
        if case=="wrong-host-header":return status==421
        if case=="non-browser-origin":return status==403
    if kind=="TLS_REJECT":
        # Require a specific TLS alert and verified server where available; never accept timeout/reset.
        reason=r.get("reason")
        if case in ("no-certificate","spoofed-header-no-certificate"):
            return reason=="TLSV13_ALERT_CERTIFICATE_REQUIRED"
        if case=="untrusted-issuer":
            return reason in {"TLSV1_ALERT_UNKNOWN_CA","SSLV3_ALERT_BAD_CERTIFICATE","SSLV3_ALERT_CERTIFICATE_UNKNOWN","TLSV1_ALERT_CERTIFICATE_UNKNOWN"}
        if case=="expired-certificate":
            return reason in {"SSLV3_ALERT_CERTIFICATE_EXPIRED","TLSV1_ALERT_CERTIFICATE_EXPIRED"}
    return False

def make_untrusted(temp):
    k=ec.generate_private_key(ec.SECP384R1());t=now()
    cert=(x509.CertificateBuilder().subject_name(name(CLIENT)).issuer_name(name(CLIENT)).public_key(k.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(t-timedelta(seconds=30)).not_valid_after(t+timedelta(minutes=5))
          .add_extension(x509.BasicConstraints(False,None),True)
          .add_extension(x509.SubjectAlternativeName([x509.DNSName(CLIENT)]),False)
          .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),False)
          .sign(k,hashes.SHA384()))
    crt=Path(temp)/"untrusted.crt";key=Path(temp)/"untrusted.key"
    for path,data in ((crt,pem(cert)),(key,k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))):
        with path.open("xb") as f:f.write(data)
        path.chmod(0o600)
    return crt,key

async def sdk_tools(ctx,probe_id,url=URL):
    require(version("mcp")==SDK_VERSION,"Unexpected MCP SDK")
    async with httpx.AsyncClient(verify=ctx,trust_env=False,follow_redirects=False,
              timeout=httpx.Timeout(8,connect=5),limits=httpx.Limits(max_keepalive_connections=0),
              headers={"X-P10-Probe-ID":probe_id}) as http:
        async with streamable_http_client(url,http_client=http,terminate_on_close=False) as (read,write,session_id):
            async with ClientSession(read,write,read_timeout_seconds=timedelta(seconds=8)) as session:
                init=await session.initialize()
                require(init.protocolVersion==PROTOCOL and init.serverInfo.name=="project10-kingdoms" and session_id() is None)
                listed=await session.list_tools()
                require(len(listed.tools)==5 and {x.name for x in listed.tools}==set(INPUTS))
                traces=[]
                for kingdom in ("falcon","lindworm"):
                    op="get_kingdom_status"
                    r=await session.call_tool(op,{"kingdom":kingdom})
                    require(not r.isError and r.structuredContent is not None)
                    receipt=parse_receipt(r.structuredContent)
                    require(receipt.operation==op and receipt.kingdom==kingdom and receipt.data.state=="healthy-simulation")
                    traces.append({"request_id":receipt.request_id,"operation":op,"kingdom":kingdom})
    return {"probe_id":probe_id,"protocol":PROTOCOL,"sdk":SDK_VERSION,"traces":traces}

def tcp_denied(host,port):
    infos=socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)
    require(bool(infos),"DNS resolution required")
    for family,typ,proto,_,address in infos:
        with socket.socket(family,typ,proto) as sock:
            sock.settimeout(4)
            try:sock.connect(address)
            except TimeoutError:continue
            except OSError:return False
            return False
    return True

def mounted_certificates():
    root=loadcrt(TRUST/"root.crt");ca=loadcrt(TRUST/"pki-client.crt");infra=loadcrt(TRUST/"pki-infra.crt")
    ca_check(root,ROOT_CN,1);ca_check(ca,CLIENT_CA_CN,0,root);ca_check(infra,INFRA_CA_CN,0,root)
    gateway=loadcrt(TRUST/"gateway.crt")
    gateway.verify_directly_issued_by(infra)
    require(gateway.subject==name(GATEWAY) and gateway.not_valid_before_utc<=now()<gateway.not_valid_after_utc,"Gateway certificate invalid")
    fresh=loadcrt(FRESH/"tls.crt");old=loadcrt(OLD/"tls.crt")
    leaf_check(fresh,loadkey(FRESH/"tls.key"),ca,CLIENT,ExtendedKeyUsageOID.CLIENT_AUTH)
    leaf_check(old,loadkey(OLD/"tls.key"),ca,CLIENT,ExtendedKeyUsageOID.CLIENT_AUTH,expired=True)
    validate_chain(FRESH/"tls.crt",fresh,ca);validate_chain(OLD/"tls.crt",old,ca)
    require(fingerprint(fresh)==fingerprint(loadcrt(TRUST/"client.crt")) and fingerprint(old)==fingerprint(loadcrt(TRUST/"expired.crt")),"Mounted leaf drift")
    require(spki(fresh.public_key())!=spki(old.public_key()),"Fresh key reused")
    return fingerprint(gateway)

def run(mode):
    report={"probe":"gate04-"+mode,"scope":"live","status":"FAIL","checks":{},"cases":{}}
    if mode=="denied":
        report["checks"]["gateway-from-unapproved-pod"]= "PASS" if tcp_denied(GATEWAY,443) else "FAIL"
        report["status"]="PASS" if all(x=="PASS" for x in report["checks"].values()) else "FAIL"
        return report
    gw_hash=mounted_certificates();report["gateway_sha256"]=gw_hash
    root=TRUST/"root.crt";fresh=tls_context(root,FRESH/"tls.crt",FRESH/"tls.key")
    none=tls_context(root);expired=tls_context(root,OLD/"tls.crt",OLD/"tls.key")
    def case(label,ctx,**kwargs):
        r=raw_request(ctx,uuid.uuid4().hex,gw_hash,**kwargs)
        report["cases"][label]=r
        report["checks"][label]="PASS" if acceptable(label,r,gw_hash) else "FAIL"
    case("trusted-transport",fresh)
    if mode=="exercise":
        case("no-certificate",none)
        with TemporaryDirectory(prefix="p10-untrusted-") as temp:
            c,k=make_untrusted(temp);case("untrusted-issuer",tls_context(root,c,k))
        case("expired-certificate",expired)
        case("spoofed-header-no-certificate",none,extra={"X-Client-Verify":"SUCCESS","X-Client-DN":"CN="+CLIENT})
        case("wrong-server-hostname",fresh,sni="not-gateway.invalid")
        case("tls12-rejected",tls_context(root,FRESH/"tls.crt",FRESH/"tls.key",ssl.TLSVersion.TLSv1_2,ssl.TLSVersion.TLSv1_2))
        case("wrong-host-header",fresh,header_host="not-gateway.invalid")
        case("non-browser-origin",fresh,extra={"Origin":"https://not-gateway.invalid"})
        report["checks"]["direct-mcp-denied"]="PASS" if tcp_denied(MCP_HOST,8080) else "FAIL"
    # Actual MCP calls after negative attempts; no mutation.
    report["cases"]["sdk-tools"]=asyncio.run(asyncio.wait_for(sdk_tools(fresh,uuid.uuid4().hex),timeout=70))
    report["checks"]["sdk-tools"]="PASS"
    report["status"]="PASS" if all(x=="PASS" for x in report["checks"].values()) else "FAIL"
    return report

def main():
    for logger in ("mcp","httpx","httpcore"):logging.getLogger(logger).setLevel(logging.CRITICAL)
    mode=sys.argv[1] if len(sys.argv)==2 else ""
    try:
        require(mode in ("exercise","denied","after"))
        result=run(mode)
    except Exception as exc:
        result={"probe":"gate04-"+mode,"scope":"live","status":"FAIL","error":type(exc).__name__}
    print(json.dumps(result,separators=(",",":")),flush=True)
    return 0 if result["status"]=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
