# Package verification — local only

Actual local Python 3.12 tests with mcp==1.30.0:
- Four unittest methods passed.
- Real loopback MCP SDK client and server with two independent HTTP backend
  instances passed all 23 non-cluster checks (25 in the live exercise).
- Exactly 14 successful invocations and five rejections correlated across
  client, dispatcher and separate backend app logs. Tests rejected missing
  receipt evidence and a synthetic dispatch on a rejected invocation.
- Redirect and HTTP 503 did not trigger automatic repeat calls; mismatched
  backend receipt rejected.
- Static generation of 15 Kubernetes objects in six groups, private
  service shape and restrictive Pod settings checked.

Not performed: building/pushing the container, Kubernetes API admission,
applying manifests, actual GKE rollout, or NetworkPolicy tests in GKE.
The student must execute the live exercise and validator. No report is
prepopulated as PASS. Do not represent this package as a live deployment.
