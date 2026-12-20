"""Temporary header observer: no raw request header dumps; no secrets; no authZ."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from uuid import UUID

KNOWN={"chewbacca","darth-malgus","hk-47"}
def uuid_or_none(value):
    try:
        return value if str(UUID(value))==value else None
    except (ValueError,TypeError,AttributeError):
        return None

def observe(headers):
    def values(name): return headers.get_all(name,[])
    names=values("X-Consumer-Username")
    ids=values("X-Consumer-ID")
    traces=values("X-Trace-ID")
    return {"trace_id":uuid_or_none(traces[0]) if len(traces)==1 else None,
            "username":names[0] if len(names)==1 and names[0] in KNOWN else None,
            "username_count":len(names),"consumer_id":uuid_or_none(ids[0]) if len(ids)==1 else None,
            "consumer_id_count":len(ids),"apikey_present":bool(values("apikey")),
            "anonymous_present":bool(values("X-Anonymous-Consumer")),
            "credential_identifier_present":len(values("X-Credential-Identifier"))==1,
            "forged_credential_identifier_present":"synthetic-forged-id" in values("X-Credential-Identifier")}

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_GET(self):
        if self.path=="/healthz":
            self.send_response(200); self.end_headers(); self.wfile.write(b"ok"); return
        if self.path!="/":
            self.send_response(404); self.end_headers(); return
        result=observe(self.headers)
        encoded=json.dumps(result,separators=(",",":")).encode()
        print(encoded.decode(),flush=True)
        self.send_response(200); self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(encoded))); self.end_headers(); self.wfile.write(encoded)

if __name__=="__main__":
    HTTPServer(("0.0.0.0",8080),Handler).serve_forever()
