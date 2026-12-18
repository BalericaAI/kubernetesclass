# Drill 03 — ImagePullBackOff

## 1a — Commands to debug

```
kubectl -n drill-03 get pods                 # see the state flapping
kubectl -n drill-03 describe pod <pod>       # read the pull error text
```

## 1b — Most likely symptom / root cause

Pod flaps between `ErrImagePull` and `ImagePullBackOff`. Describe shows
the registry answering "not found": the tag **`nginx:1.99-malgus` does
not exist**. The team meant `nginx:1.27`.

## 1c — EXAMPLE OUTPUT

```
Events:
  Warning  Failed   Failed to pull image "nginx:1.99-malgus":
                    rpc error: ... nginx:1.99-malgus: not found
  Warning  Failed   Error: ErrImagePull
  Normal   BackOff  Back-off pulling image "nginx:1.99-malgus"
```

## The fix

```
kubectl -n drill-03 set image deploy/web web=nginx:1.27
kubectl -n drill-03 rollout status deploy/web
./malgus.sh check 03
```

## Exam reflex being built

`ImagePullBackOff` has exactly three usual suspects: wrong name/tag,
private registry auth, or network to the registry. `describe pod`
prints the registry's actual error — read it, don't guess.
