CKA Muscle Memory Malgus Lab
Read This While Your Coffee Is Brewing

⚔️ Welcome

This is not a normal class.

This is a short, focused transformation from:

“I understand Kubernetes”

to

“I can fix Kubernetes under pressure.”

You already have the knowledge.
You’ve deployed clusters, used GitOps, touched security, observability, multi-cloud…

Now we sharpen the edge.

---

## How this lab works

Ten drills. Each one breaks the cluster in a way the CKA exam (and
production, and your pager) will break it for you. You get a ticket,
a stopwatch, and a broken namespace. Fix it, check it, move on.

The exam gives you roughly 6 minutes per question. Every drill has a
par time. Under par = exam ready. Over par = run it again tomorrow.
Muscle memory is built by repetition, not by understanding.

## Prerequisites

Any cluster you can point kubectl at. All drills are cloud-agnostic:

- kind (fastest): `kind create cluster --name malgus`
- minikube, EKS, GKE — all fine

Verify you're pointed at a cluster you're allowed to break:

```
kubectl config current-context
kubectl get nodes
```

## Running drills

```
cd cka
./malgus.sh list          # see all drills
./malgus.sh start 01      # break the cluster, print the ticket, start the clock
./malgus.sh check 01      # verify your fix, report your time vs par
./malgus.sh reset 01      # wipe the drill namespace
./malgus.sh score         # scoreboard across all 10
```

Each drill lives in its own namespace (`drill-01` … `drill-10`), so you
can keep several active — except drill 09, which taints the nodes.
Run 09 by itself and reset it when you pass.

## The drills

| # | Drill | Failure layer (generalguidance.txt) | Par |
|---|-------|-------------------------------------|-----|
| 01 | pending-resources | B — Pending (insufficient CPU/mem) | 5m |
| 02 | pending-selector | B — Pending (nodeSelector mismatch) | 5m |
| 03 | imagepull | C — ImagePullBackOff | 4m |
| 04 | crashloop | D — CrashLoopBackOff (config) | 8m |
| 05 | pvc-pending | E — PVC not binding | 6m |
| 06 | no-endpoints | F — Service selector mismatch | 6m |
| 07 | wrong-targetport | F — Service port chain broken | 7m |
| 08 | rbac-denied | A — Forbidden (RBAC, least privilege) | 8m |
| 09 | taint-gate | B — Taints & tolerations | 7m |
| 10 | bad-rollout | Rollback under pressure | 5m |

The failure-layer letters map to the debug tree in
`generalguidance.txt` at the repo root. That document is your
laminated card; these drills are the reps.

## Rules of engagement

1. Read the ticket. The symptom is the ticket, not the YAML.
2. Debug from the cluster, not from the repo. `describe`, `logs`,
   `events`, `get endpoints` — the answer is always in the cluster.
3. Do NOT open `solutions/` until you pass or blow past 2× par.
   Peeking builds nothing.
4. When you pass, run the drill again the next day. Under par twice
   in a row = that reflex is yours.

## Solutions

`solutions/` has one file per drill in the debugtest.txt format:
commands to debug (1a), root cause (1b), example output (1c), the fix,
and the exam reflex each drill is installing.

## After the drills

- Retake the whole set in one sitting: 10 drills, 61 minutes of par.
  That's a mock exam.
- Then go book the CKA. Three Kubestronauts by Vegas.
