# Drill 02 — Pending pod (nodeSelector)

## 1a — Commands to debug

```
kubectl -n drill-02 describe pod <pod>        # Events
kubectl get nodes --show-labels
```

## 1b — Most likely symptom / root cause

Pod is `Pending` with plenty of free CPU/memory. Describe shows a
**node affinity/selector mismatch**: the pod demands
`disktype: ssd-nvme-gen5` and no node carries that label.

## 1c — EXAMPLE OUTPUT

```
Events:
  Warning  FailedScheduling  0/1 nodes are available: 1 node(s) didn't
                             match Pod's node affinity/selector.
```

## The fix (two valid paths — both are CKA answers)

**Path A — fix the pod** (the selector was wrong):

```
kubectl -n drill-02 edit deploy web
# delete the nodeSelector block entirely
```

**Path B — fix the node** (the selector was right, the label is missing):

```
kubectl label node <node> disktype=ssd-nvme-gen5
```

Then:

```
./malgus.sh check 02
```

## Exam reflex being built

Pending with free capacity → compare pod `nodeSelector`/affinity against
`kubectl get nodes --show-labels`. One of the two sides is lying.
