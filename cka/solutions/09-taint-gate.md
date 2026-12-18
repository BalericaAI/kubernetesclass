# Drill 09 — Taint blocks scheduling

## 1a — Commands to debug

```
kubectl -n drill-09 describe pod web          # Events name the taint
kubectl get nodes
kubectl describe node <node> | grep -i taint
```

## 1b — Most likely symptom / root cause

Pod `Pending`. Events say the node has a taint the pod doesn't
tolerate: **`gate=closed:NoSchedule`** (the platform team's
"maintenance"). The ticket forbids touching the node, so the pod
needs a toleration.

## 1c — EXAMPLE OUTPUT

```
Events:
  Warning  FailedScheduling  0/1 nodes are available: 1 node(s) had
           untolerated taint {gate: closed}. preemption: 0/1 nodes
           are available: 1 Preemption is not helpful for scheduling.

$ kubectl describe node malgus-control-plane | grep -i taint
Taints:  gate=closed:NoSchedule
```

## The fix

Pods are mostly immutable — delete and re-create with a toleration:

```
kubectl -n drill-09 delete pod web
```

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: drill-09
  labels:
    app: web
spec:
  tolerations:
    - key: gate
      operator: Equal
      value: closed
      effect: NoSchedule
  containers:
    - name: web
      image: nginx:1.27
      ports:
        - containerPort: 80
      resources:
        requests:
          cpu: 50m
          memory: 64Mi
```

```
kubectl apply -f fixed-pod.yaml
./malgus.sh check 09
./malgus.sh reset 09        # removes the taint so other drills schedule again
```

## Exam reflex being built

Taints live on nodes, tolerations live on pods, and the Events section
quotes the exact taint that blocked you — copy it into the toleration.
Know the three effects: NoSchedule, PreferNoSchedule, NoExecute.
