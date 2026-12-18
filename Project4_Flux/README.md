# Project 4 — GitOps with Flux (Splunk, dev)

Same GitOps promise as Project 2, different engine. Flux has no UI and no
opinions to click through — it is two reconciliation loops and a Git repo.
By the end you will have Splunk deployed, drift-corrected, pruned, and
TLS-enabled **without ever applying an app manifest by hand**.

## Why this lab matters

| You practice | Real job skill |
| --- | --- |
| GitRepository + Kustomization CRs | The Flux mental model used in thousands of orgs |
| `prune: true` | Understanding that *removal from Git* is also a deploy |
| `wait: true` + probes | Making pipelines block on *actual* readiness |
| Comparing Flux vs Argo CD | Choosing tools with reasons, not vibes |

## The Flux mental model (two loops)

```
   GitRepository CR                    Kustomization CR
        │                                   │
        v                                   v
 source-controller ── artifact ──> kustomize-controller ──> kubectl-ish apply
 "fetch Git, store a tarball"      "render folder, apply, prune, wait"
```

Troubleshooting always starts with: *which loop is unhappy?*
`flux get sources git -A` (fetch problems) vs
`flux get kustomizations -A` (render/apply problems).

## Part 1 — Install Flux (pinned, and why this pin)

```bash
kubectl apply -f https://github.com/fluxcd/flux2/releases/download/v2.7.5/install.yaml

kubectl -n flux-system get pods     # 6 controllers Ready
flux check                          # "all checks passed"
```

**Why v2.7.5?** Flux releases support a narrow Kubernetes window. Current Flux
(v2.10+) demands K8s ≥ 1.35 and `flux check` fails on our 1.32 class clusters.
v2.7.5 is the newest release whose support window covers 1.32. Lesson: a
version pin is a *compatibility decision*, not just reproducibility hygiene.

(Option A in [`instructions.txt`](instructions.txt) shows `flux bootstrap` —
the CLI-driven path that also commits Flux's own manifests to your repo. We use
the YAML path in class so you see every object.)

## Part 2 — Point Flux at Git, tell it what to apply

The lab files live in [`lab_github/`](lab_github/). Replace the placeholder
repo URL, then:

```bash
cd lab_github
kubectl apply -f 01-gitrepository.yaml            # watch THIS repo
kubectl apply -f 02-kustomization-splunk-dev.yaml # apply THIS folder

flux get sources git -A          # READY True, "stored artifact for revision main@sha1:..."
flux get kustomizations -A       # READY True, "Applied revision: main@sha1:..."
```

If the Kustomization errors with *path not found* — normal! You haven't pushed
the folder yet. Flux reports reality, continuously.

## Part 3 — Put Splunk in Git

Your repo needs this layout (see [`lab_github/folderlayout.txt`](lab_github/folderlayout.txt)):

```
clusters/dev/splunk/
  kustomization.yaml   namespace.yaml   secret.yaml   configmap.yaml
  pvc.yaml             service.yaml     statefulset.yaml
```

Copy the files from `lab_github/`, commit, push, and either wait (interval
1m) or force it:

```bash
flux reconcile kustomization splunk-dev -n flux-system --with-source
kubectl -n splunk-dev get pods,svc,pvc
```

**What you should see:** `splunk-0` Running **1/1**, PVC Bound, service
`28091/TCP` (dev port, per the class convention enforced in Project 3).

**Why the probes matter here:** the Kustomization sets `wait: true`, which
blocks until workloads are *Ready*. Without a readinessProbe, "Ready" means
"container started" and students port-forward into a 503. With the probes,
`wait: true` means "Splunk Web answers." Pipelines are only as honest as your
probes.

## Part 4 — The two GitOps money shots

**Drift correction** — delete something Flux manages:

```bash
kubectl -n splunk-dev delete svc splunk
flux reconcile kustomization splunk-dev -n flux-system
kubectl -n splunk-dev get svc splunk      # it's back
```

**Prune** — remove a file from Git (and its `kustomization.yaml` entry), push,
reconcile:

```bash
kubectl -n splunk-dev get cm prune-demo
# Error from server (NotFound) ... prune: true deleted it
```

Git is the inventory. Not in Git ⇒ not in the cluster. This is why `prune: true`
deserves respect: a careless `git rm` **is** a production delete.

## Part 5 — TLS via GitOps

No kubectl for the app from here on — you change Git:

1. Add `issuer.yaml` (self-signed ClusterIssuer) and `ingress.yaml`
   (TLS Ingress for `splunk-dev.example.com`, backend `splunk:28091`).
2. Replace your repo's `kustomization.yaml` with `tls_kustomization.yaml`
   (same list + issuer + ingress).
3. Commit, push, reconcile.

```bash
kubectl -n splunk-dev get certificate   # splunk-web-tls READY True
kubectl -n splunk-dev get ingress
```

cert-manager issues the cert; NGINX terminates TLS and forwards to the
Service. For a real domain + Let's Encrypt, use the `public_ip_*.yaml`
variants (staging first — rate limits are real).

## Flux vs Argo CD (you now have standing to answer)

| | Argo CD (Project 2) | Flux (this project) |
| --- | --- | --- |
| UI | first-class | none (CLI + CRs) |
| App model | `Application` / `AppProject` | `GitRepository` + `Kustomization` |
| Multi-tenancy guardrails | AppProjects | namespaces + RBAC on CRs |
| Feel | platform console | plumbing that disappears into the cluster |

## Troubleshooting

| Symptom | First command | Usual cause |
| --- | --- | --- |
| Source not READY | `kubectl -n flux-system logs deploy/source-controller --tail=100` | wrong URL, private repo without credentials |
| Kustomization not READY | `kubectl -n flux-system logs deploy/kustomize-controller --tail=100` | path typo, invalid YAML, kustomize build error |
| `flux check` fails on K8s version | — | version pin vs cluster (see Part 1) |
| Apply hangs then times out | workload never became Ready | probes failing — check the pod, not Flux |

## Files in this project

| File | Purpose |
| --- | --- |
| `instructions.txt` | Full narrative incl. bootstrap option and debug section |
| `lab_github/` | The complete lab: Flux CRs, Splunk manifests, TLS variants, instructions |
| `github_gitsource.yaml`, `bitbucket_gitsource.yaml`, `ADO_gitsource.yaml` | GitRepository per forge |
| `myrepo.yaml` + `kustomization.yaml` / `splunk_kustomization.yaml` | Generic Option-B snippets |

## Reflection

1. `prune: true`: name one incident it prevents and one it could cause.
2. Where did "deployment access" go in this model? Who needs cluster
   credentials anymore — and who no longer does?
3. When would you pick Flux over Argo CD, and the reverse?
