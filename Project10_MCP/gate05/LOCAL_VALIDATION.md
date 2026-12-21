# Local validation — 2026-12-20

Executed with Python 3.12 and Gate02 pinned MCP 1.30.0, Uvicorn 0.52.1, Pydantic 2.13.4, cryptography 50.0.0, httpx 0.28.1.

Command (from gate05):
```bash
python -m unittest discover -s tests -v
```

Result: **4 tests passed**.

- test_manifests_and_cert_binding: checked exact upstream directives, private HTTPS service, six scoped rules, distinct cert keys, no private key material in manifests, no approved gateway private key in negative Job.
- test_real_tls_and_sdk: actual local TCP TLS1.3 server with mandatory client certificates, exact SNI, real MCP SDK discovery and calls, Pydantic forwarding, synthetic backend ASGI applications and actual correlated tool events. Verified missing certificate denied access (verified peer then connection closed in local asyncio transport), real AI client denied, same-profile unenrolled leaf denied, wrong SNI rejected and approved peer with forged metadata denied.
- test_reject_bad_identity: strict Pydantic literal principal rejects wrong value.
- test_validator_rejects_forged_trace: synthetic in-memory evidence fixture validates four joined traces; tampering with forwarded identity causes validator rejection. It is not real evidence.

Also checked CLI help and Python compilation. These prove local code/protocol behavior only. No NGINX binary, OpenBao, GKE API or NetworkPolicy runtime was available locally. No live deployment, NGINX runtime test, issuer-role creation or live PASS has been asserted. Actual student cluster acceptance is required; the report is generated only when student runs live validator. No private test credentials packaged.
