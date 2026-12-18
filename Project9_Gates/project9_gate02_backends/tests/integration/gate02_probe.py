"""In-cluster client embedded in the temporary Gate 02 Pod, not in the image.
Uses only Python stdlib; fixed destinations, no redirects, proxies or retries.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import sys
import urllib.error
import urllib.request
from uuid import UUID, uuid4

PORTS = {"falcon": 12000, "lindworm": 3653}
MUTATIONS = {"write", "restart", "delete"}
# Independent expected HTTP contract; do not derive from backend implementation.
CASES = [
    ("health", "GET", "/healthz", 200, None),
    ("ready", "GET", "/readyz", 200, None),
    ("read", "GET", "/read", 200, "read"),
    ("status", "GET", "/status", 200, "status"),
    ("write", "POST", "/write", 200, "write"),
    ("restart", "POST", "/restart", 200, "restart"),
    ("delete-simulation", "DELETE", "/delete", 200, "delete"),
    ("unknown-route", "GET", "/unknown", 404, None),
    ("wrong-method", "POST", "/read", 405, None),
    ("invalid-trace", "GET", "/read", 400, None),
    ("unexpected-body", "POST", "/write", 400, None),
    ("unexpected-query", "GET", "/status?unexpected=1", 400, None),
]
RECEIPT_KEYS = {"schema_version", "event_id", "trace_id", "timestamp", "source",
                "event_type", "resource", "operation", "backend_instance",
                "execution_outcome", "simulated", "effect"}


def canonical_uuid(value):
    try:
        return isinstance(value, str) and str(UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


def valid_receipt(obj, resource, operation, trace):
    if not isinstance(obj, dict) or set(obj) != RECEIPT_KEYS:
        return False
    fixed = {"schema_version": "1", "source": "backend", "event_type": "backend_execution",
             "resource": resource, "operation": operation, "trace_id": trace,
             "execution_outcome": "success", "effect": "none"}
    if any(obj[k] != val for k, val in fixed.items()):
        return False
    if obj["simulated"] is not (operation in MUTATIONS):
        return False
    if not all(canonical_uuid(obj[k]) for k in ("event_id", "trace_id", "backend_instance")):
        return False
    try:
        ts = dt.datetime.fromisoformat(obj["timestamp"].replace("Z", "+00:00"))
        return ts.utcoffset() == dt.timedelta(0)
    except (ValueError, TypeError, AttributeError):
        return False


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch(url, method, headers, body):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with opener.open(req, timeout=4) as resp:
            raw = resp.read(8193)
            return resp.status, json.loads(raw) if len(raw) <= 8192 else None
    except urllib.error.HTTPError as exc:
        # Error bodies may contain untrusted content. Never retain or print.
        status = exc.code
        exc.close()
        return status, None
    except (OSError, ValueError, urllib.error.URLError):
        return None, None


def execute_case(resource, base, case, run_id):
    ident, method, path, expected, operation = case
    trace = None if ident == "invalid-trace" else str(uuid4())
    headers = {"X-Trace-ID": trace or "not-a-uuid"}
    body = b'{"unexpected":true}' if ident == "unexpected-body" else None
    status, obj = fetch(base + path, method, headers, body)
    record = {"run_id": run_id, "resource": resource, "case_id": ident,
              "trace_id": trace, "status": status, "receipt": None, "health": None}
    ok = status == expected
    if operation:
        ok = ok and valid_receipt(obj, resource, operation, trace)
        if ok:
            record["receipt"] = obj
    elif ident in ("health", "ready"):
        health = {"resource": resource, "status": "ok" if ident == "health" else "ready"}
        ok = ok and obj == health
        if ok:
            record["health"] = health
    # Never emit arbitrary response bodies, error strings, URLs or header values.
    return record, ok


def main():
    run_id = os.environ["PROBE_RUN_ID"]
    domain = os.environ["CLUSTER_DOMAIN"]
    if not canonical_uuid(run_id):
        return 2
    success = True
    for resource, port in PORTS.items():
        base = f"http://{resource}-service.{resource}.svc.{domain}:{port}"
        for case in CASES:
            record, ok = execute_case(resource, base, case, run_id)
            print(json.dumps(record, separators=(",", ":")), flush=True)
            success = success and ok
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
