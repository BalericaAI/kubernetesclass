# Evidence

mock.json and live.json are separate acceptance records (with SHA256 sidecars), not interchangeable. Each emits a static dashboard.html, metrics.prom and optional Jira/Slack handoff.md in its own outputs directory. Raw tokens, private keys, logs, internal exception messages and unrestricted model output must not be attached. Instructor verifies hashes and records reviewer identity/time; integrity hash is not signed attestation. Do not upload real student reports to external providers or Jira without approval. Use a new path per re-run.
