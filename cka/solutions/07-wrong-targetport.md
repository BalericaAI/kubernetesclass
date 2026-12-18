# Drill 07 — Service with wrong targetPort

## 1a — Commands to debug

```
kubectl -n drill-07 get endpoints web -o wide     # endpoints EXIST... note the port
kubectl -n drill-07 describe svc web              # Port vs TargetPort
kubectl -n drill-07 get pod <pod> -o jsonpath='{.spec.containers[0].ports}'
kubectl -n drill-07 run tmp --rm -it --image=curlimages/curl \
  --restart=Never -- curl -v -m 5 http://web/
```

## 1b — Most likely symptom / root cause

This is the evil twin of drill 06. Endpoints exist (selector is fine),
but the service forwards to **targetPort 8080** while nginx listens on
**80**. Traffic arrives at a port where nothing is listening →
connection refused, even though every object looks healthy.

## 1c — EXAMPLE OUTPUT

```
$ kubectl -n drill-07 get endpoints web
NAME   ENDPOINTS           AGE
web    10.244.0.17:8080    3m      <-- endpoint port is 8080

$ kubectl -n drill-07 describe svc web | grep -E 'Port|TargetPort'
Port:              http  80/TCP
TargetPort:        8080/TCP            <-- container listens on 80

$ ... curl -v http://web/
curl: (7) Failed to connect to web port 80: Connection refused
```

## The fix

```
kubectl -n drill-07 patch svc web --type=json \
  -p='[{"op":"replace","path":"/spec/ports/0/targetPort","value":80}]'
./malgus.sh check 07
```

## Exam reflex being built

Three ports, one chain, know it cold:
`port` (what callers dial) → `targetPort` (where the service forwards)
→ `containerPort` (where the app actually listens).
`targetPort` must equal what the app listens on. Verify with a curl pod,
not with your imagination.
