# Project 3 — Policy as Code with OPA Gatekeeper

Argo CD (Project 2) guards what *it* deploys. But anyone with `kubectl` can
still create anything. **OPA Gatekeeper** closes that gap: it sits in the
Kubernetes admission path and rejects non-compliant objects *no matter who or
what submits them* — humans, CI, Argo CD, everything.

## Why this lab matters

| You practice | Real job skill |
| --- | --- |
| Admission webhooks | Understanding the last line of defense in a cluster |
| ConstraintTemplates (Rego) | Policy-as-code, the dominant pattern (OPA/Gatekeeper, Kyverno) |
| Constraints with parameters | Writing one policy, enforcing many rules |
| Reading webhook denials | Debugging "why won't my YAML apply?!" in locked-down orgs |

## The two-object model (memorize this)

```
ConstraintTemplate  =  the LAW's text      (Rego logic + schema for parameters)
        │ creates a new CRD kind
        v
Constraint          =  the LAW applied     (which kinds, which parameters)

kubectl apply ──> API server ──> Gatekeeper webhook ──> allow / DENY
```

Template first, constraint second. The template creates a brand-new CRD kind;
the constraint is an instance of it. Applying them out of order gives you
`no matches for kind` — not a bug, just physics.

> **Hard-won lesson baked into these files:** modern Gatekeeper enforces
> *structural schemas*. Every `openAPIV3Schema` in a template must declare
> `type: object` — without it the template is rejected with
> `must not be empty for specified object fields`. Our templates carry the fix
> and a comment, because this is the #1 thing that breaks older tutorials.

## Part A — Install Gatekeeper (pinned)

Helm (preferred, see [`helm_gatekeeper.txt`](helm_gatekeeper.txt)) or raw
manifest (see [`kube_gatekeeper.txt`](kube_gatekeeper.txt)):

```bash
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper/v3.19.1/deploy/gatekeeper.yaml

kubectl -n gatekeeper-system get pods                        # audit + 3 controllers Ready
kubectl get validatingwebhookconfigurations | grep gatekeeper
```

Never install a policy engine from `master`. A policy engine that changes
under you is itself a policy violation.

## Part B — First law: no namespace may be named `bad`

A deliberately silly rule so you can see the machinery with zero noise:

```bash
kubectl apply -f deny-bad-ns-template.yaml
kubectl apply -f deny-bad-ns-constraint.yaml

kubectl create namespace bad
```

**What you should see:**

```
Error from server (Forbidden): admission webhook "validation.gatekeeper.sh"
denied the request: [deny-bad-namespace] namespace name 'bad' is not allowed
```

`kubectl create namespace good` still works. Clean up:

```bash
kubectl delete constraint deny-bad-namespace
kubectl delete constrainttemplate k8sdenybaddemo
```

## Part C — The homework: real policies (in `homework/`)

Two production-flavored rules that protect the Splunk estate from Projects 1–2.
Deployment order matters — see [`homework/lab_gatekeeper.txt`](homework/lab_gatekeeper.txt):

```bash
cd homework
kubectl apply -f 00-namespaces.yaml                       # namespaces + env labels
kubectl apply -f 10-template-argo-app-env-namespace.yaml  # law 1 text
kubectl apply -f 20-template-splunk-service-port-by-env.yaml
kubectl apply -f 11-constraint-argo-app-env-namespace.yaml  # laws applied
kubectl apply -f 21-constraint-splunk-service-port-by-env.yaml
kubectl apply -f 30-app-splunk-prod.yaml -f 31-app-splunk-dev.yaml -f 32-app-splunk-test.yaml
```

**Law 1 — environment lock:** an Argo CD `Application` labeled `env=prod` may
only target namespace `splunk-prod` (same for dev/test).

**Law 2 — the class port convention, now enforced:**

| Namespace | Allowed `splunk` Service port |
| --- | --- |
| `splunk-prod` | **8091** |
| `splunk-dev` | **28091** |
| `splunk-test` | **18091** |

### Now cheat. Watch it fail.

```bash
kubectl apply -f 40-cheat-prod-to-dev.yaml
```
```
denied the request: [argo-app-env-namespace-lock] DENY: ArgoCD Application
env=prod must deploy only to namespace splunk-prod (got splunk-dev)
```

```bash
kubectl apply -f 41-cheat-prod-service-wrong-port.yaml
```
```
denied the request: [splunk-service-port-lock] DENY: Service splunk in
namespace splunk-prod must expose port 8091 (got 28091)
```

**Defense in depth:** in Project 2 the AppProject rejected the same prod→dev
cheat inside Argo CD. Gatekeeper rejects it at the API server — even from a
cluster-admin with kubectl. Two independent layers, one promise.

## How to read the Rego (homework template, annotated)

```rego
violation[{"msg": msg}] {                 # fires when ALL lines below are true
  is_argocd_app                           # the object is an argoproj Application
  env := input.review.object.metadata.labels[env_key]   # read its env label
  allowed := input.parameters.allowedNamespaceByEnv[env] # look up the law table
  destns := input.review.object.spec.destination.namespace
  destns != allowed                       # the actual crime
  msg := sprintf("DENY: ... env=%v ... %v (got %v)", [env, allowed, destns])
}
```

Rego rules are AND-chains: every statement must hold or the rule simply
doesn't fire. There is no `if/else` — absence of violation *is* the allow.

## Troubleshooting

| Symptom | Meaning / fix |
| --- | --- |
| `no matches for kind K8s...` applying a constraint | Template not applied yet (or just applied — give the CRD a few seconds) |
| Template rejected: `must not be empty for specified object fields` | Missing `type: object` in the schema — see note at top |
| Constraint exists but nothing is denied | Parameters key mismatch — the constraint's keys must match what the Rego reads (`allowedNamespaceByEnv` vs `allowedPortByEnv` — don't mix the root-level and homework variants) |
| Everything is being denied | `kubectl -n gatekeeper-system logs deploy/gatekeeper-controller-manager --tail=200` |

> **Heads-up on the root-level files:** `opa_constraint.yaml` contains the
> *template* and `opa_mapping.yaml` the *constraint* (the names are historical).
> They are an alternate classwork variant of the homework set — internally
> consistent, but **don't mix** one set's template with the other set's
> constraint: the parameter shapes differ and the policy silently no-ops.

## Files in this project

| File | Purpose |
| --- | --- |
| `helm_gatekeeper.txt` / `kube_gatekeeper.txt` | Install paths (Helm / raw manifest) |
| `Gatekeeper_test.txt` | The Part B demo script + cleanup |
| `deny-bad-ns-template.yaml` / `deny-bad-ns-constraint.yaml` | First law |
| `homework/` | Numbered, ordered lab: namespaces, templates, constraints, apps, cheats |
| `opa_constraint.yaml` (template!) / `opa_mapping.yaml` (constraint!) | Alternate classwork variant |
| `opa_constraint_port.yaml` / `opa_constraint_allowed_ports.yaml` | Alternate port-law variant |
| `prodport.yaml`, `splunkdevportl.yaml`, `splunktestport.yaml` | Known-good Services for positive tests |

## Reflection

1. Gatekeeper denied the cheat that Argo CD's AppProject would also have
   denied. Why keep both layers?
2. Why does the port law key off the *namespace* instead of trusting a label
   on the Service itself?
3. What is the blast radius of a bad ConstraintTemplate vs a bad Constraint?
