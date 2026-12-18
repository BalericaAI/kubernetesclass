# Project 1 — Splunk on Kubernetes with Ingress + TLS

Deploy a real, stateful application (Splunk Enterprise) onto Kubernetes the way a
platform team would: storage first, then workload, then service, then external
access, then certificates. Nothing in this lab is a toy — every object here is
something you will touch in production.

## Why this lab matters

| You practice | Real job skill |
| --- | --- |
| PVCs and StatefulSets | Running stateful software (databases, SIEMs) on K8s |
| Service `port` vs `targetPort` | Debugging "service exists but nothing answers" |
| Ingress + cert-manager | TLS automation, the way every modern org does it |
| Probes | Making "Ready" actually mean ready |

## Architecture

```
Browser ──HTTPS──> NGINX Ingress ──> Service (port 8091) ──> Splunk Pod (port 8000)
                        │                                        │
                   cert-manager                            PVC /opt/splunk/var
                 (Let's Encrypt)
```

**Class port convention:** the Service listens on **8091** and forwards to
Splunk Web's real container port **8000**. Learn this now — Projects 2, 3, and 4
build on it (prod `8091`, dev `28091`, test `18091`).

## Key facts about Splunk in a container

- Image is pinned: `splunk/splunk:9.4`. Never run `:latest` in class or prod —
  you cannot reproduce or roll back what you cannot name.
- Splunk 9.4 requires **two** acceptance env vars or it refuses to start:
  `SPLUNK_START_ARGS: --accept-license` and
  `SPLUNK_GENERAL_TERMS: --accept-sgt-current-at-splunk-com`.
- Splunk Web listens on **8000**, management API on **8089**.
- Mutable state lives under `/opt/splunk/var` — that is what the PVC mounts.
- First boot takes a few minutes. This is why the manifests use a
  **startupProbe** (be patient) plus a **readinessProbe** (don't send traffic
  until Splunk Web answers).

## Part A — Deployment + PVC + Service (default namespace)

```bash
kubectl apply -f splunk-pvc.yaml
kubectl apply -f splunk-deployment.yaml
kubectl apply -f splunk-service.yaml

kubectl get pods
kubectl get pvc        # must be Bound before the pod can start writing
kubectl get svc
```

**What this does:** the PVC claims persistent storage, the Deployment runs one
Splunk pod with the license env vars and probes, and the Service gives it a
stable in-cluster name.

**Verify from inside the cluster** (class convention 8091 → 8000):

```bash
kubectl run tmp-curl --rm -it --image=curlimages/curl --restart=Never -- \
  curl -s -o /dev/null -w "%{http_code}\n" http://splunk-service:8091/en-US/account/login
```

**What you should see:** `200`. If you get a connection error, check
`kubectl get endpoints splunk-service` — a Service with no endpoints means the
selector doesn't match the pod labels, or the pod isn't Ready yet.

## Part B — The production shape: StatefulSet bundle (namespace `splunk`)

```bash
kubectl apply -f splunk-statefulset.yaml
kubectl -n splunk get pods,svc,pvc,ingress
```

**Why a StatefulSet instead of a Deployment?** Stable pod identity
(`splunk-0`), ordered startup, and — the big one — `volumeClaimTemplates`:
each replica gets its own PVC automatically, and the PVC survives pod
deletion. Delete the pod; the data comes back. That is the whole point.

The bundle contains, in one file: Namespace, Secret (admin password),
ConfigMap (license/terms env), headless Service (StatefulSet DNS), the
ClusterIP Service (8091 → 8000), the StatefulSet (50Gi claim), and an Ingress.

## Part C — TLS with cert-manager

Always start with the **staging** issuer. Let's Encrypt production rate-limits
you after a handful of failures, and failed labs burn through that fast.

```bash
kubectl apply -f clusterissuer-letsencrypt-staging.yaml
kubectl apply -f splunk-ingress-tls.yaml
```

**Verify issuance:**

```bash
kubectl -n splunk get certificate        # READY should become True
kubectl -n splunk describe certificate
kubectl -n splunk get secret splunk-tls  # kubernetes.io/tls, 3 data keys
```

**How HTTP-01 works (know this for interviews):** cert-manager creates a
temporary pod + ingress route at
`/.well-known/acme-challenge/<token>`; Let's Encrypt fetches it over plain
HTTP on port 80; if the token matches, you get a cert. This is why DNS must
point at your ingress and port 80 must be reachable.

**Switch to production** only after staging shows `READY True`:

```bash
kubectl apply -f clusterissuer-letsencrypt-prod.yaml
# edit splunk-ingress-tls.yaml: cert-manager.io/cluster-issuer: "letsencrypt-prod"
kubectl apply -f splunk-ingress-tls.yaml
```

## Stop-and-Fix rule

Do not proceed to the next part if any of these are true:

- Pods are not Ready
- PVC is not Bound
- Service has no Endpoints
- Ingress has no Address
- Certificate is not Ready

This is how real teams avoid disasters. The full stage-by-stage version with
commands lives in [`splunkchecklist.txt`](splunkchecklist.txt).

## Troubleshooting

| Symptom | First command | Usual cause |
| --- | --- | --- |
| Pod `Pending` | `kubectl -n splunk describe pod splunk-0` | PVC not Bound / no storage class |
| Pod `Running` but curl fails | `kubectl -n splunk logs splunk-0 --tail=50` | Splunk still initializing — wait for the startupProbe |
| Pod crash-loops at boot | logs mention license/terms | missing `SPLUNK_GENERAL_TERMS` |
| Service connection refused | `kubectl -n splunk get endpoints` | `targetPort` ≠ container port (must be 8000) |
| Certificate stuck | `kubectl -n splunk get challenges,orders` | DNS not pointing at ingress, port 80 blocked |
| Cert issued but browser warns | you're on staging | expected — switch to prod issuer |

## Files in this project

| File | Purpose |
| --- | --- |
| `splunk-pvc.yaml` | Standalone PVC for Part A |
| `splunk-deployment.yaml` | Splunk as a Deployment (Part A teaching shape) |
| `splunk-service.yaml` | ClusterIP Service, 8091 → 8000 |
| `splunk-statefulset.yaml` | Full production-shaped bundle in namespace `splunk` |
| `splunk-ingress-tls.yaml` | Ingress with cert-manager annotation |
| `clusterissuer-letsencrypt-staging.yaml` / `-prod.yaml` | ACME issuers |
| `deploymentcommands.txt` | Raw command crib sheet |
| `splunkchecklist.txt` | Stage-by-stage roadmap with Stop-and-Fix checkpoints |

## Reflection

1. Why does the Service expose 8091 while the container listens on 8000?
   Who benefits from that indirection?
2. What exactly would be lost if the PVC disappeared? What survives?
3. Why do we *want* the staging certificate to be untrusted by the browser?
