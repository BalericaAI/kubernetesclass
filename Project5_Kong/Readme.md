# Project 5 — Kong Lab 1: Gateway Routing

Put an API gateway in front of a service and route by path. This is the
foundation lab — Labs 2 (auth), 3 (rate limiting), and the Two Kingdoms finale
all build on this exact setup, so get it solid.

## Why this lab matters

**"Kong gives a central place to manage inbound traffic, path routing, and
later security policies. It separates application logic from traffic
control."** Clients never talk to pods. They talk to the gateway; the gateway
enforces intent.

| Object | Its one job |
| --- | --- |
| Deployment | manages Pods |
| Service | abstracts Pod access (stable name + port) |
| Ingress | declares routing *intent* |
| Kong | *enforces* that intent |

## Architecture

```
Client ──> Kong Gateway (proxy) ──> hello-service:80 ──> http-echo pods :5678
                 ▲
     Kong Ingress Controller (KIC)
     watches Ingress objects, programs Kong
```

The controller pod *translates* Kubernetes resources into Kong configuration;
the gateway pod *carries* the traffic. Two pods, two jobs — find them both in
Phase 3.

## Phase 1 — Deploy the application

```bash
kubectl apply -f yaml/helloapp.yaml      # 2 replicas of hashicorp/http-echo:1.0.0
kubectl apply -f yaml/helloservice.yaml  # port 80 -> targetPort 5678
kubectl get pods
kubectl get svc
```

## Phase 3 — Install Kong (pinned)

```bash
helm repo add kong https://charts.konghq.com
helm repo update
kubectl create namespace kong

# Pin the chart so every student gets the same Kong (0.24.0 = Gateway 3.9 / KIC 3.5)
helm install kong kong/ingress -n kong --version 0.24.0

kubectl get pods -n kong
kubectl get svc -n kong
```

**Question time:**
1. What is the controller pod?
2. What is the proxy Service?
3. What is the namespace separation buying us?

## Phase 4 — Route /hello through Kong

```bash
kubectl apply -f yaml/kong_helloingress.yaml
```

Two annotations/fields to understand, not memorize:

- `ingressClassName: kong` — *this* Ingress belongs to Kong (not NGINX).
- `konghq.com/strip-path: "true"` — Kong removes `/hello` before forwarding,
  so the app receives `/`. Apps shouldn't need to know their public prefix.

## How to test (works everywhere, including kind/minikube)

On kind/minikube the proxy's LoadBalancer sits `<pending>` forever — that's
normal. Port-forward instead:

```bash
kubectl -n kong port-forward svc/kong-gateway-proxy 8080:80 &
curl http://localhost:8080/hello
curl http://localhost:8080/wrongpath
```

(On a cloud cluster, use the proxy Service's EXTERNAL-IP.)

**What you should see:**

```
Hello from Kong Lab 1          <- /hello, HTTP 200

{"message":"no Route matched with those values", ...}   <- /wrongpath, HTTP 404
```

Note *who* answered the 404: Kong itself, not the app. The request never left
the gateway. That's the mental model clicking into place.

## Break it on purpose

**Failure A — wrong Service name.** Edit the Ingress backend to
`hello-servicex`, re-apply, curl.
*Hint: note the status code and who generates the error.*

**Failure B — wrong targetPort.** Change the Service's `targetPort: 5678` to
`9999`, re-apply, curl.
*Hint: compare with Failure A — who is reachable and who is not?*

**Failure C — strip-path removed.**

```bash
kubectl annotate ingress hello-ingress konghq.com/strip-path-
```

*Hint: curl still works! The echo app answers every path. The difference shows
up in* `kubectl logs deploy/hello-app --tail=5` — *compare the request path the
pod receives with and without strip-path.*

Restore everything (`kubectl apply -f yaml/`) before moving on.

## Useful commands

```bash
kubectl get ingress
kubectl describe ingress hello-ingress
kubectl logs -n kong deploy/kong-controller --tail=50
```

## Classwork

See [`classwork.md`](classwork.md): diagram, YAML, test evidence (one success,
one failure + explanation), reflection, and the finale — `/hello`, `/weather`,
`/status`, all through Kong. Instructor answer key:
[`yaml/kong_multiroutes.yaml`](yaml/kong_multiroutes.yaml) (one Ingress, three
paths, three Services — delete `hello-ingress` first since it also claims
`/hello`).

## Reflection

1. Why would an organization put Kong in front of services instead of exposing
   each app directly?
2. What happens to `/hello` requests between "Ingress applied" and "KIC
   finished programming Kong"? What does that tell you about the controller's
   role?
