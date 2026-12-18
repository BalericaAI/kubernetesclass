# Drill 04 — CrashLoopBackOff

## 1a — Commands to debug (in this exact order)

```
kubectl -n drill-04 get pods
kubectl -n drill-04 logs <pod> --previous --tail=50    # the dying container's last words
kubectl -n drill-04 describe pod <pod>
kubectl -n drill-04 get cm
kubectl -n drill-04 describe cm app-config
```

## 1b — Most likely symptom / root cause

Pod cycles start → die → back-off. The logs say it plainly:

The app requires `/config/app.conf`. The ConfigMap is mounted at
`/config`, but its data key is **`application.conf`**, so the file the
app wants never appears. Wrong key name = missing file = crash.

## 1c — EXAMPLE OUTPUT

```
$ kubectl -n drill-04 logs app-xxxxx --previous
booting app...
FATAL: required config file /config/app.conf not found

$ kubectl -n drill-04 get pods
NAME        READY   STATUS             RESTARTS      AGE
app-xxxxx   0/1     CrashLoopBackOff   5 (90s ago)   4m
```

## The fix

Rename the key inside the ConfigMap (the container command stays
untouched, per the ticket):

```
kubectl -n drill-04 edit cm app-config
# change the data key 'application.conf' -> 'app.conf'
```

Mounted ConfigMaps propagate on a delay. Don't sit there watching the
back-off timer — bounce the pod:

```
kubectl -n drill-04 delete pod -l app=app
kubectl -n drill-04 rollout status deploy/app
./malgus.sh check 04
```

## Exam reflex being built

CrashLoop = the container RAN and chose death. `logs --previous` first,
always — the previous container's output is the crime scene. Then map
what it wanted to what the ConfigMap/Secret actually provides.
