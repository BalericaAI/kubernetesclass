# Drill 01 — Pending pod (resources)

## 1a — Commands to debug

```
kubectl -n drill-01 get pods
kubectl -n drill-01 describe pod <pod>     # read the Events at the bottom
kubectl get nodes
kubectl describe node <node> | grep -A5 Allocatable
```

## 1b — Most likely symptom / root cause

Pod is `Pending`, nothing is crashing. Describe shows the scheduler
rejecting every node: the deployment requests **64 CPUs and 128Gi of
memory**. No node can satisfy that, so the pod never schedules.

## 1c — EXAMPLE OUTPUT

```
Events:
  Type     Reason            Message
  ----     ------            -------
  Warning  FailedScheduling  0/1 nodes are available: 1 Insufficient cpu,
                             1 Insufficient memory. preemption: 0/1 nodes
                             are available: 1 No preemption victims found.
```

## The fix

Lower the requests to something a node can actually give you:

```
kubectl -n drill-01 edit deploy web
```

```yaml
resources:
  requests:
    cpu: 100m
    memory: 128Mi
  limits:
    cpu: 500m
    memory: 256Mi
```

Then confirm:

```
kubectl -n drill-01 rollout status deploy/web
./malgus.sh check 01
```

## Exam reflex being built

`Pending` + no errors = **scheduler problem**. `describe pod` → Events,
always. The Events section names the exact constraint that failed.
