"""Small lab probes: publish only fixed assessment records, never credentials."""
import json
import os
import socket
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

def emit(name, status, detail):
    print(json.dumps({"probe": name, "status": status, "detail": detail}), flush=True)

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"project10-ok")
    def log_message(self, *_):
        pass

def network(mode):
    host = os.environ["TARGET_HOST"]
    port = int(os.environ.get("TARGET_PORT", "8080"))
    try:
        socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        emit(mode, "FAIL", "DNS lookup failed; cannot establish network result")
        return 1
    try:
        import urllib.request
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
            f"http://{host}:{port}/", timeout=5
        ) as response:
            valid = response.status == 200 and response.read(64) == b"project10-ok"
        if not valid:
            emit(mode, "FAIL", "Unexpected response from target")
            return 1
        success = mode == "net-allow"
        emit(mode, "PASS" if success else "FAIL", "Target reached")
        return 0 if success else 1
    except (TimeoutError, ConnectionError) as exc:
        from socket import timeout
        # Denial requires a connection timeout; refused/reset is ambiguous.
        success = mode != "net-allow" and isinstance(exc, (TimeoutError, timeout))
        emit(mode, "PASS" if success else "FAIL", "TCP timeout" if success else "Connection failure")
        return 0 if success else 1
    except Exception as exc:
        import urllib.error
        success = (mode != "net-allow" and isinstance(exc, urllib.error.URLError)
                   and isinstance(exc.reason, TimeoutError))
        emit(mode, "PASS" if success else "FAIL", "TCP timeout" if success else type(exc).__name__)
        return 0 if success else 1

def vertex():
    try:
        from google import genai
        from google.genai import types
        import google.auth
        from google.auth.compute_engine import Credentials
        credentials, _ = google.auth.default()
        if not isinstance(credentials, Credentials):
            emit("vertex", "FAIL", "ADC was not metadata-based; check credential configuration")
            return 1
        client = genai.Client(vertexai=True, project=os.environ["GCP_PROJECT"],
                              location=os.environ["VERTEX_LOCATION"], credentials=credentials,
                              http_options=types.HttpOptions(api_version="v1", timeout=30000))
        response = client.models.generate_content(
            model=os.environ["VERTEX_MODEL_ID"],
            contents="Return a short greeting for an authorized classroom connectivity test.",
            config=types.GenerateContentConfig(max_output_tokens=128, temperature=0))
        ok = bool(response.text and response.text.strip())
        emit("vertex", "PASS" if ok else "FAIL", "Non-empty Gemini response" if ok else "No usable text")
        return 0 if ok else 1
    except Exception as exc:
        emit("vertex", "FAIL", type(exc).__name__)
        return 1

if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "server":
        HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
    if mode == "vertex":
        sys.exit(vertex())
    if mode in {"net-allow", "net-egress-deny", "net-ingress-deny"}:
        sys.exit(network(mode))
    sys.exit(2)
