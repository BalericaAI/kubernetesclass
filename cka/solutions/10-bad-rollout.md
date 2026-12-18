# Drill 10 — Bad rollout, roll it back

## 1a — Commands to debug

```
kubectl -n drill-10 rollout status deploy/web      # confirms it's stuck
kubectl -n drill-10 get pods                       # old pod Running, new pod failing
kubectl -n drill-10 rollout history deploy/web     # what revisions exist?
```

## 1b — Most likely symptom / root cause

Release 2.0 shipped image `nginx:2.0-malgus`, which doesn't exist.
The rollout is wedged: surge pod stuck in `ImagePullBackOff`, old pod
still serving. The ticket says restore service NOW — this is not a
debugging task, it's a **rollback** task. Speed is the skill.

## 1c — EXAMPLE OUTPUT

```
$ kubectl -n drill-10 get pods
NAME          READY   STATUS             RESTARTS   AGE
web-5d8-xxx   1/1     Running            0          6m    <- rev 1, still alive
web-7f9-yyy   0/1     ImagePullBackOff   0          2m    <- rev 2, never coming up

$ kubectl -n drill-10 rollout history deploy/web
REVISION  CHANGE-CAUSE
1         <none>
2         release 2.0
```

## The fix

```
kubectl -n drill-10 rollout undo deploy/web
kubectl -n drill-10 rollout status deploy/web      # watch it settle
./malgus.sh check 10
```

(`rollout undo --to-revision=1` if you need a specific revision.)

## Exam reflex being built

`rollout history` → `rollout undo` → `rollout status`. Three commands,
under a minute, zero YAML. When prod is down and the cause is a release,
you roll back first and debug release 2.0 on a branch, later.
