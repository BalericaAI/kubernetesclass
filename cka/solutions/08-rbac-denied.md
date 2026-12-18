# Drill 08 — RBAC: ServiceAccount denied

## 1a — Commands to debug

```
kubectl auth can-i list pods -n drill-08 \
  --as=system:serviceaccount:drill-08:app-sa          # confirm the denial
kubectl -n drill-08 get role,rolebinding
kubectl -n drill-08 describe role pod-reader          # what does it GRANT?
kubectl -n drill-08 describe rolebinding app-sa-pod-reader
```

## 1b — Most likely symptom / root cause

The binding is fine — right ServiceAccount, right Role name. The Role
is the liar: it grants get/list/watch on **configmaps**, not **pods**.
Someone "set up RBAC" by copy-pasting the wrong resource.

## 1c — EXAMPLE OUTPUT

```
$ kubectl auth can-i list pods -n drill-08 --as=system:serviceaccount:drill-08:app-sa
no

$ kubectl -n drill-08 describe role pod-reader
PolicyRule:
  Resources   Non-Resource URLs  Resource Names  Verbs
  ---------   -----------------  --------------  -----
  configmaps  []                 []              [get list watch]
```

## The fix

Point the Role at the resource the agent actually needs:

```
kubectl -n drill-08 edit role pod-reader
# resources: ["configmaps"]  ->  resources: ["pods"]
```

Verify like the exam will:

```
kubectl auth can-i list pods -n drill-08 \
  --as=system:serviceaccount:drill-08:app-sa     # yes
./malgus.sh check 08
```

**Do not** solve this by binding cluster-admin. The check runs
`can-i delete secrets` as that ServiceAccount and fails you if the
answer is yes. Least privilege is the whole point of RBAC.

## Exam reflex being built

RBAC debugging is a three-legged stool: Subject → Binding → Role.
`kubectl auth can-i ... --as=` tests the whole chain in one command;
`describe` each leg to find which one is wrong.
