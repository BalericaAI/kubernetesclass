# Local validation status

Six local tests passed:
1. Generated actual prior-gate NGINX source is hardened additively; narrow policies, separate SAs, read-only containers and private memory mount verified.
2. Real loopback TCP connect and refused classification, no external connections.
3. Synthetic complete 320-record matrix passes and tampered/missing/wrong-address evidence is rejected.
4. Actual independent test CA and signed public certificates reconstruct controlled refresh from mocked prior reports, no private files read.
5. Synthetic EndpointSlice inventory rejects unintended ready probe.
6. Synthetic rate/authorization/receipt evidence is correlated, including forwarded-denial rejection.

Pinned Python environment has no broken requirements (pip check). Python/JSON syntax, Bash syntax in walkthrough code blocks and argument parser help checks pass. No real GKE, live NGINX, OpenBao, Keycloak, OPA, IAM, CNI or Vertex access was available in the authoring environment. No claim that the full live network matrix, server-side admission, actual rate/body/timeout or IAM/RBAC tests have already passed. Execute the complete lab in the isolated configured student cluster; preserve real evidence and obtain instructor sign-off. Jira remains To Do.
