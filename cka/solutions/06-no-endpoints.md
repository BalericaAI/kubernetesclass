# Drill 06 — Service with no endpoints

## 1a — Commands to debug

```
kubectl -n drill-06 get svc web
kubectl -n drill-06 get endpoints web          # THE command for this class of bug
kubectl -n drill-06 describe svc web           # read the Selector line
kubectl -n drill-06 get pods --show-labels
```

## 1b — Most likely symptom / root cause

Pods Running and Ready, service exists, but `get endpoints web` is
**empty**. The service selector says `app: webb` (typo); the pods are
labeled `app: web`. Selector matches nothing → no endpoints → connection
refused for every caller.

## 1c — EXAMPLE OUTPUT

```
$ kubectl -n drill-06 get endpoints web
NAME   ENDPOINTS   AGE
web    <none>      3m

$ kubectl -n drill-06 describe svc web | grep Selector
Selector:  app=webb

$ kubectl -n drill-06 get pods --show-labels
NAME         READY   STATUS    LABELS
web-xxxxx    1/1     Running   app=web,...
```

## The fix

```
kubectl -n drill-06 patch svc web -p '{"spec":{"selector":{"app":"web"}}}'
kubectl -n drill-06 get endpoints web          # addresses appear immediately
./malgus.sh check 06
```

## Exam reflex being built

"Service doesn't work but pods are fine" → `get endpoints` FIRST.
Empty endpoints means selector mismatch or pods not Ready. Ten seconds,
every time, before you touch anything else.
