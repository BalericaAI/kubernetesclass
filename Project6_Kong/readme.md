# Project 6 — Kong Lab 2: API Key Authentication

In Lab 1, Kong decided **where** traffic goes. In Lab 2, Kong decides **who**
is allowed to send it. The punchline you should feel by the end:
*"I can block access to services without touching application code."*

## Why this lab matters

| Concept | Real job role |
| --- | --- |
| Kong plugin config | Platform Engineer |
| API authentication | Security Engineer |
| Consumer identity | IAM Engineer |

## Architecture

```
Client ──(apikey header)──> Kong Gateway ──> hello-service ──> pods
                                 │
                       key-auth plugin:
                       no/invalid key -> 401, request never leaves Kong
```

## The three objects of Kong auth (modern KIC)

| Object | What it is | File |
| --- | --- | --- |
| `KongPlugin` (key-auth) | the lock on the door | `yaml/kong_plugin_api.yaml` |
| `KongConsumer` | an identity Kong knows | `yaml/chewbacca.yaml` |
| **Secret** labeled `konghq.com/credential: key-auth` | that identity's key | `yaml/chewbacca_key.yaml` |

> **History note (and exam bait):** old tutorials show `kind: KongCredential`.
> That CRD was **removed** from the Kong Ingress Controller in 2.x. Credentials
> today are plain Kubernetes Secrets with a credential-type label, referenced
> from the consumer's `credentials:` list. If a tutorial shows `KongCredential`,
> it's describing a Kong that no longer exists.

Also load-bearing: the KongConsumer carries
`kubernetes.io/ingress.class: kong` — without that annotation KIC silently
ignores the consumer and you will chase a 401 forever.

## Starting point

Lab 1 working: `curl http://localhost:8080/hello` → `Hello from Kong Lab 1`
(with the `kong-gateway-proxy` port-forward from Lab 1 still running).

## Phase 1 — Prove it's open

```bash
curl http://localhost:8080/hello        # 200 — anyone. Maybe you have Lizzo pics there...
```

## Phases 2–3 — Lock the door, prove it's locked

```bash
kubectl apply -f yaml/kong_plugin_api.yaml     # the plugin (the lock)
kubectl apply -f yaml/apply_key_ingress.yaml   # hello-ingress now wears it
curl http://localhost:8080/hello
```

**What you should see:**

```
{"message":"No API key found in request"}      HTTP 401
```

The app never saw the request. Zero application code changed. That's the
lesson.

## Phases 4–6 — Give Chewbacca access

```bash
kubectl apply -f yaml/chewbacca_key.yaml   # Secret: the credential
kubectl apply -f yaml/chewbacca.yaml       # Consumer: the identity, linked to it

curl http://localhost:8080/hello -H "apikey: super-secret-key"
```

**What you should see:** `Hello from Kong Lab 1` — HTTP 200.

**Verify the plumbing:**

```bash
kubectl get kongplugin
kubectl get kongconsumer               # PROGRAMMED should be True
kubectl get secret chewbacca-apikey    # credentials are Secrets in modern KIC
kubectl describe ingress hello-ingress
```

## Break it on purpose ([`failure.txt`](failure.txt))

| Failure | Do | Observe | Why |
| --- | --- | --- | --- |
| A — wrong header name | `-H "api_key: super-secret-key"` | 401 | key-auth reads `apikey` by default; `api_key` is just a header Kong ignores |
| B — wrong key | `-H "apikey: lizzo-booty-key"` | 401 | key exists as a header, matches no consumer credential |
| C — plugin not attached | `kubectl annotate ingress hello-ingress konghq.com/plugins-` | **200 without any key** | the route has no lock; the plugin object existing is not enough |
| D — consumer deleted | `kubectl delete kongconsumer chewbacca` | 401 *with the valid key* | the key string is worthless without an identity it belongs to |

Restore after: re-apply `apply_key_ingress.yaml` and `chewbacca.yaml`, confirm
200 with the key.

**The deeper point of A/B vs C/D:** A and B are *client-side* mistakes (Kong is
doing its job). C and D are *operator-side* mistakes (the lock or the identity
is gone). Same 401 for the client in three of the four — logs and `kubectl get`
tell them apart, not the status code.

## Deliverables ([`classwork.txt`](classwork.txt))

1. Evidence: curl without key → 401, with key → 200.
2. Your YAML: KongPlugin, KongConsumer, credential Secret.
3. Answer: *Where is authentication enforced?* → At the Kong gateway, before
   traffic reaches the service.

## Reflection

1. Why is gateway auth better than coding auth inside every app? What happens
   at 50 microservices?
2. Which team should own Kong in a company — and who gets paged for Failure C?
