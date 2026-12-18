# Drill 05 — PVC Pending

## 1a — Commands to debug

```
kubectl -n drill-05 get pvc
kubectl -n drill-05 describe pvc data
kubectl get storageclass
kubectl -n drill-05 describe pod <pod>     # shows "unbound PersistentVolumeClaims"
```

## 1b — Most likely symptom / root cause

Pod `Pending` because its volume can't bind. The PVC names
StorageClass **`fast-ssd-gen5`**, which does not exist on this cluster.
`kubectl get storageclass` shows what the cluster really offers
(on kind: `standard`).

## 1c — EXAMPLE OUTPUT

```
$ kubectl -n drill-05 describe pvc data
Status:  Pending
Events:
  Warning  ProvisioningFailed  storageclass.storage.k8s.io
           "fast-ssd-gen5" not found

$ kubectl get storageclass
NAME                 PROVISIONER             ...
standard (default)   rancher.io/local-path   ...
```

## The fix

`spec.storageClassName` is immutable on a PVC — delete and re-create it
with a class that exists (or none at all, to take the default):

```
kubectl -n drill-05 delete pvc data
```

Re-apply just the PVC with the corrected class:

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: data
  namespace: drill-05
spec:
  storageClassName: standard     # or omit the line entirely
  accessModes:
    - ReadWriteOnce
  resources:
    requests:
      storage: 1Gi
```

The Pending web pod binds the new claim on its own. If it's stubborn:

```
kubectl -n drill-05 delete pod -l app=web
kubectl -n drill-05 rollout status deploy/web
./malgus.sh check 05
```

## Exam reflex being built

PVC Pending → `describe pvc` + `get storageclass`, side by side.
And remember which PVC fields are immutable — on the exam, delete and
re-create beats fighting the API server.
