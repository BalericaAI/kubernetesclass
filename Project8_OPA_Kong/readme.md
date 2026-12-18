# Project 8 — Two Kingdoms, One Gate (Kong + OPA finale)

> Two applications. Two users. One gateway.
> Your job: prevent the wrong user from accessing the wrong system.
> **Kong handles identity. Policy decides authorization.**

Falcon and Lindworm are two internal platforms. Not all users are equal. Not
all access is allowed. And Kong alone is no longer enough — policy now judges
intent. This is your first real *platform system*: everything from Labs 1–3
plus OPA, composed.

## The mission

| User | Key | Allowed access | Anything else |
| --- | --- | --- | --- |
| chewbacca | `wookie-power` | **falcon ONLY** | denied |
| darth-malgus | `sith-control` | **lindworm ONLY** | denied |

No Lizzo banana for violators.

## Architecture — three independent layers

```
            Client (apikey)
               │
   [1] Kong Gateway ── key-auth: WHO are you?        (401 if unknown)
               │        acl:      may you be HERE?    (403 if wrong kingdom)
       ┌───────┴────────┐
       v                v
 namespace falcon   namespace lindworm
 svc :12000         svc :3653
       ▲                ▲
   [2] OPA Gatekeeper: admission — services in these namespaces
       may ONLY use their assigned port (cluster-level law)
   [3] python-gate (ops ns): a policy enforcement point in code —
       same rules, expressed in Python (compare the layers!)
```

Layer 1 guards *requests*. Layer 2 guards *cluster objects*. Layer 3 shows the
same policy as an application — so you can argue about where policy belongs.

## Stage 0–1 — Namespaces, apps, services

```bash
cd yaml
kubectl apply -f namespaces.yaml
kubectl apply -f falcon_deployment.yaml -f Lindworm_Deployment.yaml
kubectl apply -f services.yaml
```

**Gotcha worth a whiteboard moment:** `http-echo` listens on **5678** no
matter what `containerPort` says — `containerPort` is *documentation*, not
configuration. These deployments pass `-listen=:12000` / `-listen=:3653`
explicitly. If a service ever "connection refused"s you, check what the process
*actually* listens on before blaming the Service.

| Kingdom | Namespace | Service | Port |
| --- | --- | --- | --- |
| Falcon | `falcon` | `falcon-service` | **12000** |
| Lindworm | `lindworm` | `lindworm-service` | **3653** |

## Stages 2–3 — Kong: identity + kingdom routing

```bash
kubectl apply -f chewbaccakey.yaml   # key-auth Secret + ACL group Secret (falcon-users)
kubectl apply -f malguskey.yaml      # key-auth Secret + ACL group Secret (lindworm-users)
kubectl apply -f consumers.yaml      # chewbacca + darth-malgus, linked to their Secrets
kubectl apply -f kong_routes.yaml    # /falcon + /lindworm ingresses, key-auth + acl plugins
```

How authorization works here — two plugins, two questions:

- **key-auth** answers *who you are* (the Secret labeled
  `konghq.com/credential: key-auth`). Unknown ⇒ **401**.
- **acl** answers *what you may reach*. Each consumer carries an ACL group
  Secret (`falcon-users` / `lindworm-users`); each ingress allows exactly one
  group. Wrong group ⇒ **403**.

(KongPlugin is a namespaced resource — that's why each kingdom has its own
key-auth + acl pair in `kong_routes.yaml`.)

**Remember:** Kong → authentication *and gateway-level* authorization.
OPA → *cluster-level* authorization decisions. Different layers, same intent.

## Test the mission

```bash
curl http://localhost:8080/falcon   -H "apikey: wookie-power"   # 200 Falcon system online
curl http://localhost:8080/lindworm -H "apikey: sith-control"   # 200 Lindworm system online
```

Now try to cheat:

```bash
curl http://localhost:8080/lindworm -H "apikey: wookie-power"
```

**What you should see:**

```
{"message":"You cannot consume this service"}        HTTP 403
```

And the full matrix (collect this as evidence):

| Request | Result |
| --- | --- |
| chewbacca → /falcon | 200 |
| malgus → /lindworm | 200 |
| chewbacca → /lindworm | **403** |
| malgus → /falcon | **403** |
| no key → anything | **401** |

401 vs 403 is the whole lab in two numbers: *unknown* vs *known but not
allowed*.

## Phase 4 — OPA Gatekeeper: the cluster-level law

Ports are not just convention anymore — they're law:

```bash
cd ../OPA
kubectl apply -f opa_constraint_template.yaml
kubectl apply -f opa_constraint_ports.yaml
```

Try to smuggle a wrong-port service into falcon:

```bash
kubectl -n falcon create service clusterip sneaky --tcp=9999:12000
```

**What you should see:**

```
denied the request: [enforce-namespace-ports] Falcon namespace must use port 12000
```

Even cluster-admin kubectl can't break the convention now. (The conceptual
user/path rego in [`OPA/opa.yaml`](OPA/opa.yaml) is the *idea*; the gateway ACL
and the python-gate are its two running implementations.)

## Bonus layer — the Python gate ([`python/python-gate.yaml`](python/python-gate.yaml))

A FastAPI service that enforces the same user→kingdom table in code, then
proxies to the real backend:

```
GET /gate/falcon   + apikey: wookie-power  -> 200 {"message": "Access granted", ...}
GET /gate/lindworm + apikey: wookie-power  -> 403 User chewbacca is not allowed to access lindworm
GET /gate/falcon   + apikey: wrong         -> 401 Invalid API key
```

Discussion it exists to provoke: this gate works — so why do we prefer the
Kong/OPA layers? (Answers involve: who maintains it, how it scales to 50
services, what happens when the policy changes, and what a bug here costs.)

## Troubleshooting

| Symptom | Check |
| --- | --- |
| 404 from Kong on /falcon | ingress in the `falcon` namespace? `kubectl -n falcon get ingress` |
| 401 with a correct key | consumer PROGRAMMED? `kubectl get kongconsumer` — and does it reference the right Secret? |
| 403 for the *right* user | ACL group Secret vs the ingress `allow` list — exact string match |
| connection refused behind a 200 route | the `-listen` gotcha — what port does the process really bind? |
| constraint not firing | template applied first? `kubectl get constrainttemplates` |

**Sequencing note:** this lab reuses the consumer name `chewbacca` from Lab 2
with a new key (`wookie-power`). Labs are chapters — re-apply Lab 2's consumer
if you want to replay it.

## Reflection

1. Three layers enforced the same intent today. Which one would have caught a
   developer hard-coding `lindworm-service` into the falcon app? Which caught
   a bad `kubectl apply`? Which caught a bad HTTP request?
2. Where should the user→kingdom table live in a 100-service company — gateway
   config, admission policy, or application code? Defend your answer.
3. Why does weak routing being replaced by judgment please Darth Malgus?
