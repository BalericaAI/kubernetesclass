# Claude Code — Gate 03 engineering review

Start in plan mode (`claude --permission-mode plan`). Use the source and
synthetic examples only. Never provide your offline root keys, listener
leaf key, unseal shares, root token, token helper, private directories,
real kubeconfig, or raw audit/Secret data. Claude Code is not a CA or
privileged operator.

## Review prompts

1. "Trace the key custody from ceremony.py through configure_openbao.py.
   Identify which key is offline, which is inside OpenBao, and which is
   locally generated. Show where only CSR/public cert is transferred."
2. "Review pki_contracts.py for fixed subject, SAN and EKU enforcement.
   Explain what the signing role enforces versus independent certificate
   validation. Do not run commands or make changes."
3. "Read the two ACL and role examples. Could the client request the
   infrastructure cert, arbitrary SAN, extra TTL or a private key export?
   Explain the exact API paths and negative tests; distinguish intended
   behavior from proven live evidence."
4. "Review the constrained OpenBao Pod, Raft PVC, TLS1.3 listener and
   default-deny namespace. Explain why port-forward is a privileged admin
   exception, not the future workload enrollment path."
5. "Explain the difference between OpenBao root token, Shamir shares and
   X.509 root private key; create a human-readable key custody table."
6. "Read validate_gate03.py and tls_proof.py. Explain why the handshake
   is stronger evidence than just looking at cert metadata, and what
   it still does not prove."
7. "Threat model issuer compromise, stolen token, rollback, unavailable
   CA and a surviving TLS session. Propose bounded mitigations for
   Gate08 with fresh SPKI each time, not simply certificate renewal."

After actual deployment give Claude Code sanitized statuses only and ask
for possible hypotheses and minimal read-only observations. Never ask it
to weaken certificate verification, remove a deny policy, reinitialize/
unseal without authority, alter evidence or expose PKI to the internet.
All admin commands and ceremony steps require explicit human review.
