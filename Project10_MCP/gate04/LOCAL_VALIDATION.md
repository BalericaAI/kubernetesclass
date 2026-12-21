# Local verification — not live acceptance

Five unittest methods passed in Python 3.12 with MCP SDK 1.30.0,
cryptography 50.0.0, Pydantic 2.13.4 and httpx 0.28.1.

- Verified Gate03-shaped fixture chains, exact SAN/EKU, key match,
  fresh/expired profiles, CA fingerprints and generated 14-object
  manifest inventory; no private key in rendered manifests.
- Verified serial encoding and negative evidence correlation, rejecting
  an apparent 403 when an upstream request is recorded or the wrong
  verification reason is observed.
- Real loopback TLS1.3 fixture accepted valid mutual TLS, rejected missing
  cert, self-signed/untrusted issuer, actual expired cert, wrong server
  hostname and TLS1.2; successful trusted connection afterward.
- Actual MCP SDK sessions over loopback mutual TLS to Gate02 MCP and two
  independent synthetic backends, with four correlated tool receipts.
  Rejected missing backend/MCP receipt evidence.

Local fixtures are not OpenBao-issued certificates. NGINX binary,
container runtime and GKE API were not available in this authoring
environment: nginx -t, active NGINX release behavior and header handling,
the actual deployed gateway, Service translation and NetworkPolicy
enforcement remain mandatory live steps. No live PASS report was created.
