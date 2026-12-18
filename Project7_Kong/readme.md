# Project 7 — Kong Lab 3: Rate Limiting

Lab 2: Kong decided **who** may access the API. Lab 3: Kong decides **how
much**. The platform lesson: *a valid user can still be a problem.*

> **Scenario.** You locked the API with authentication. Good. Then Chewbacca
> sends 10,000 Lizzo-pic requests. Your app is still dead. Fix it without
> touching application code. That is a real platform-engineering problem.

## Why rate limiting exists

- protect services from accidental floods (a retry loop is a DDoS you wrote yourself)
- reduce damage from abusive clients
- preserve availability for everyone else
- make API behavior predictable enough to put in a contract

## Architecture

```
Client ──> Kong Gateway ──> hello-service ──> pods
               │
        rate-limiting plugin: 5 req/min
        request #6 in the window -> 429, never reaches the app
```

## Phase 2–3 — Create and attach the limit

```bash
kubectl apply -f yaml/rate-limit-plugin.yaml          # 5/min, policy: local
kubectl apply -f yaml/ingress_rate_limit_plugin.yaml  # hello-ingress wears it
```

- `minute: 5` — five requests per minute, then rejection.
- `policy: local` — each Kong node counts in memory. Fine for class; real
  multi-node deployments use `redis` so nodes share one count.
- Plugins attach via the `konghq.com/plugins:` annotation. To keep Lab 2's
  key-auth active **at the same time**, list both:
  `konghq.com/plugins: key-auth-plugin, rate-limit-plugin` (see the comment in
  the ingress file).

## Phase 4 — Prove normal use still works

```bash
curl http://localhost:8080/hello    # x3, all 200
```

Every 200 comes back with budget headers — show the class:

```
RateLimit-Limit: 5
RateLimit-Remaining: 2
```

## Phase 5 — Trigger the limit (bash floods)

Replace `<KONG>` with your endpoint in [`bash/simpleloop.sh`](bash/simpleloop.sh)
(no auth) or [`bash/keyloop.sh`](bash/keyloop.sh) (with key), then run.

**What you should see** (real run, 100 requests against a part-used window):

```
2   HTTP/1.1 200
98  HTTP/1.1 429
```

and on a rejected response:

```
HTTP/1.1 429 Too Many Requests
Retry-After: 25
RateLimit-Remaining: 0
```

`Retry-After` is Kong telling well-behaved clients exactly when to come back.
Real SDKs honor it; your students' retry loops should too.

## Phase 6 — k6: the grown-up flood

k6 runs scripted load (5 virtual users, 10s — see
[`javascript/rate-test.js`](javascript/rate-test.js) and the keyed variant):

```bash
k6 run rate-test.js        # ~50 requests
curl http://localhost:8080/hello    # immediately after: 429 — window exhausted
```

## The subtle one: per-consumer buckets

With key-auth **and** rate-limiting both attached, Kong counts the limit **per
consumer**: anonymous traffic shares one bucket, but authenticated Chewbacca
gets his own 5/min. Watch it (valid key, fresh window):

```
req 1-5: HTTP 200
req 6-8: HTTP 429
```

Authentication did not save him from the quota — identity just made the quota
*his*. "A valid user can still be a problem," literally.

## Failure injection ([`failure.txt`](failure.txt))

| Failure | What students learn |
| --- | --- |
| A — `minute: 1` | even normal clicking trips the limit: bad config *is* an outage |
| B — plugin created, annotation forgotten | a plugin that isn't attached protects nothing (compare Lab 2 Failure C) |
| C — attached to the wrong resource | scope matters: Ingress vs Service vs Consumer give different blast radii |
| D — 401 vs 429 confusion | identity failure and quota failure are different states |

**401 vs 403 vs 429** (own this for the exam): *who are you?* / *you may not* /
*too much, slow down*.

## Deliverables ([`classwork.txt`](classwork.txt))

1. YAML: the KongPlugin + updated Ingress annotation.
2. Evidence: low-volume 200s, flood output showing 429s.
3. Answer: *Where is throttling enforced?* → At Kong, before the upstream
   service handles the request.

## Reflection

1. Why is authentication alone not enough?
2. Why throttle at the gateway instead of inside every microservice?
3. How could a bad rate-limit config break production? Who notices first?
