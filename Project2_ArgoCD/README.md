# Project 2 — GitOps with Argo CD (Splunk dev / test / prod)

Stop `kubectl apply`-ing by hand. In this lab, **Git becomes the source of
truth** and Argo CD becomes the enforcer: it continuously compares what's in
your repo with what's in the cluster and corrects drift. Then we lock it down —
AppProjects decide *where* apps may deploy, and RBAC decides *who* may touch
them.

## Why this lab matters

| You practice | Real job skill |
| --- | --- |
| Installing Argo CD from the official pinned bundle | Operating a GitOps control plane |
| Applications for dev/test/prod | Promoting software between environments |
| AppProject destination restrictions | Guardrails that make "oops, wrong namespace" impossible |
| Argo RBAC + local users | Least-privilege for humans |

## Architecture

```
            Git repo (your Splunk manifests, overlays dev/test/prod)
                                  │  poll / webhook
                                  v
        ┌──────────────────── argocd namespace ────────────────────┐
        │ api/ui server · repo server · application controller ·   │
        │ redis · dex · CRDs: Application, AppProject               │
        └───────────────┬───────────────┬───────────────┬──────────┘
                        v               v               v
                  splunk-dev       splunk-test      splunk-prod
                 (svc 28091)       (svc 18091)      (svc 8091)
```

## Step 1 — Install (pinned, official)

```bash
kubectl apply -f argocd-namespace.yaml
kubectl apply -n argocd -f https://raw.githubusercontent.com/argoproj/argo-cd/v2.13.3/manifests/install.yaml
kubectl apply -f argocd-port.yaml     # class convention: NodePort 30081 / port 9081
```

**Why the official bundle?** Argo CD is not "three deployments" — it needs
CRDs (`Application`, `AppProject`), redis, service accounts, RBAC wiring, and
its ConfigMaps. Hand-rolling those pieces is how you get a UI with no brain.
And why `v2.13.3` instead of `stable`? Because next semester `stable` will be
something else, and your lab notes will lie to you. Pin versions.

**Verify (Stop-and-Fix):**

```bash
kubectl -n argocd get pods          # ALL Running/Ready before continuing
kubectl get crd | grep argoproj     # applications, appprojects, applicationsets
```

## Step 2 — Log in

```bash
kubectl -n argocd get secret argocd-initial-admin-secret \
  -o jsonpath='{.data.password}' | base64 -d; echo
```

Open `https://<NODE-IP>:30081` (or
`kubectl -n argocd port-forward svc/argocd-server 9081:9081` →
`https://localhost:9081`). The certificate is self-signed — the browser
warning is expected in the lab.

**Teaching point:** the initial admin secret is bootstrap material, not a
permanent credential. Change the password, then delete the secret.

## Step 3 — Deploy Splunk via Git

Edit the `repoURL` in `splunk-app.yaml` / `splunk-dev-app.yaml` /
`splunk-test-app.yaml` to *your* repo, then:

```bash
kubectl apply -f splunk-app.yaml
kubectl -n argocd get applications     # watch SYNC: Synced, HEALTH: Healthy
kubectl -n splunk-dev get pods,svc
```

**What just happened:** you declared *intent* (an `Application` object). The
repo server fetched your Git repo, rendered the manifests, and the controller
applied them. From now on, the cluster follows the repo — not your terminal.

**Prove it (drift correction):** delete the Splunk service by hand and watch
Argo CD put it back:

```bash
kubectl -n splunk-dev delete svc splunk
kubectl -n splunk-dev get svc          # it returns (selfHeal: true)
```

## Step 4 — Security lab: AppProjects (the "where" guardrail)

```bash
cd securitylab
kubectl apply -f argoproject-splunk-prod.yaml
kubectl apply -f argoproject-splunk-dev.yaml
kubectl apply -f argoproject-splunk-test.yaml
kubectl -n argocd get appprojects
```

Each AppProject pins its applications to **one destination namespace** and an
allowed repo. Then move each Application into its project (see
`securitylab/change_project_change.txt`).

**The cheat attempt** (see `securitylab/cheat_verification.txt`): point the
prod app at the dev namespace while staying in the prod project:

```yaml
spec:
  project: splunk-prod
  destination:
    namespace: splunk-dev     # <- not allowed
```

**What you should see:** Argo CD rejects the Application —
`application destination ... is not permitted in project 'splunk-prod'`.
The guardrail fires **before** anything reaches the cluster. (In Project 3,
OPA Gatekeeper adds a second, independent layer of the same promise.)

## Step 5 — RBAC: who may touch what

```bash
cd rbac
kubectl apply -f argocd-local-users.yaml   # adds local user: student
kubectl apply -f argocd-rbac-cm.yaml       # binds student -> role:devtest-operator
```

Set the student password with the CLI (see `rbac/instructions.txt`), then test:

| Action as `student` | Expected |
| --- | --- |
| Sync `splunk-dev` | allowed |
| Sync `splunk-test` | allowed |
| Sync `splunk-prod` | **denied** (permission denied) |

**Teaching point:** Argo CD RBAC is Casbin policy in a ConfigMap
(`argocd-rbac-cm`). Roles grant verbs (`get`, `sync`, ...) on
`project/application` patterns — least privilege, GitOps style.

## Troubleshooting

| Symptom | First command | Usual cause |
| --- | --- | --- |
| App stuck `Unknown` / `ComparisonError` | `kubectl -n argocd logs deploy/argocd-repo-server --tail=100` | repoURL wrong or repo unreachable |
| App `OutOfSync` forever | `kubectl -n argocd describe application <app>` | auto-sync disabled or sync error — read Conditions |
| "destination not permitted" | — | that's the AppProject doing its job |
| Login works but buttons greyed out | — | RBAC doing its job: check your role bindings |
| UI unreachable on NodePort | `kubectl -n argocd get svc` | NodePort service not applied / wrong node IP |

## Files in this project

| File | Purpose |
| --- | --- |
| `argocd-namespace.yaml` | Namespace |
| `argocd-port.yaml` | NodePort 30081 / port 9081 (class convention) |
| `deploy.txt` | Raw install crib sheet |
| `splunk-app.yaml`, `splunk-dev-app.yaml`, `splunk-test-app.yaml` | The three Applications |
| `securitylab/` | AppProjects, project-move snippets, cheat verification |
| `rbac/` | Local `student` user + Casbin policy + instructions |

## Reflection

1. If someone `kubectl apply`s a change by hand and Argo CD reverts it, where
   *should* that change have gone?
2. AppProjects restrict apps; RBAC restricts people. Give one incident each
   layer would have prevented.
3. Why pin `v2.13.3` instead of tracking `stable`?
