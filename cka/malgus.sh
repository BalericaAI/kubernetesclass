#!/usr/bin/env bash
#
# CKA Muscle Memory Malgus Lab — drill driver
#
#   ./malgus.sh start 03    break the cluster, start the clock
#   ./malgus.sh check 03    verify your fix, stop the clock
#   ./malgus.sh reset 03    wipe the drill (namespace + any node changes)
#   ./malgus.sh score       pass/fail table for all drills
#   ./malgus.sh list        list drills
#
# Works on any cluster you can point kubectl at: kind, minikube, EKS, GKE.
# State (start times) lives in /tmp/malgus — nothing is written to the repo.

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${MALGUS_STATE:-/tmp/malgus}"
mkdir -p "$STATE"

NAMES=(
  [1]="01-pending-resources"
  [2]="02-pending-selector"
  [3]="03-imagepull"
  [4]="04-crashloop"
  [5]="05-pvc-pending"
  [6]="06-no-endpoints"
  [7]="07-wrong-targetport"
  [8]="08-rbac-denied"
  [9]="09-taint-gate"
  [10]="10-bad-rollout"
)

PAR_MIN=([1]=5 [2]=5 [3]=4 [4]=8 [5]=6 [6]=6 [7]=7 [8]=8 [9]=7 [10]=5)

TAINT_KEY="gate"

usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }

num() {
  local n="${1#0}"
  [[ "$n" =~ ^[0-9]+$ ]] && [ "$n" -ge 1 ] && [ "$n" -le 10 ] \
    || { echo "No such drill: $1 (use 01..10)"; exit 1; }
  echo "$n"
}

ns_of() { printf 'drill-%02d' "$1"; }

cmd_list() {
  echo "Drills:"
  for i in $(seq 1 10); do
    printf "  %s   (par %d min)\n" "${NAMES[$i]}" "${PAR_MIN[$i]}"
  done
}

cmd_start() {
  local n ns dir
  n=$(num "$1"); ns=$(ns_of "$n"); dir="$DIR/drills/${NAMES[$n]}"

  kubectl get namespace "$ns" >/dev/null 2>&1 && {
    echo "Namespace $ns already exists. Run './malgus.sh reset $1' first."
    exit 1
  }

  kubectl create namespace "$ns" >/dev/null

  # taint must land BEFORE the pod: NoSchedule doesn't evict running pods
  [ "$n" -eq 9 ] && kubectl taint nodes --all ${TAINT_KEY}=closed:NoSchedule --overwrite >/dev/null

  kubectl apply -f "$dir/broken.yaml" >/dev/null

  case "$n" in
    10)
      # ship a good v1 first, then simulate the bad v2 release
      kubectl -n "$ns" rollout status deploy/web --timeout=180s >/dev/null
      kubectl -n "$ns" set image deploy/web web=nginx:2.0-malgus >/dev/null
      kubectl -n "$ns" annotate deploy/web kubernetes.io/change-cause="release 2.0" --overwrite >/dev/null
      ;;
  esac

  date +%s > "$STATE/drill-$n.start"
  rm -f "$STATE/drill-$n.done"
  echo "=============================================================="
  cat "$dir/symptom.txt"
  echo "=============================================================="
  echo "Clock started. Go."
}

# each check prints nothing on success; caller reports
verify() {
  local n="$1" ns; ns=$(ns_of "$n")
  case "$n" in
    1|2|3)
      kubectl -n "$ns" rollout status deploy/web --timeout=20s >/dev/null 2>&1
      ;;
    4)
      kubectl -n "$ns" rollout status deploy/app --timeout=20s >/dev/null 2>&1 || return 1
      # must be stable, not mid-crash: no container in a waiting state
      local waiting
      waiting=$(kubectl -n "$ns" get pods -l app=app \
        -o jsonpath='{range .items[*].status.containerStatuses[*]}{.state.waiting.reason}{end}' 2>/dev/null)
      [ -z "$waiting" ]
      ;;
    5)
      [ "$(kubectl -n "$ns" get pvc data -o jsonpath='{.status.phase}' 2>/dev/null)" = "Bound" ] \
        && kubectl -n "$ns" rollout status deploy/web --timeout=20s >/dev/null 2>&1
      ;;
    6|7)
      kubectl -n "$ns" run "malgus-check-$RANDOM" --image=curlimages/curl:8.11.1 \
        --restart=Never --rm -i --quiet --command -- \
        curl -sf -m 5 -o /dev/null http://web/ >/dev/null 2>&1
      ;;
    8)
      local sa="system:serviceaccount:$ns:app-sa"
      [ "$(kubectl auth can-i list pods -n "$ns" --as="$sa" 2>/dev/null)" = "yes" ] || return 1
      [ "$(kubectl auth can-i watch pods -n "$ns" --as="$sa" 2>/dev/null)" = "yes" ] || return 1
      # least privilege: fail anyone who solved this with cluster-admin / wildcards
      [ "$(kubectl auth can-i delete secrets -n "$ns" --as="$sa" 2>/dev/null)" = "no" ]
      ;;
    9)
      kubectl -n "$ns" wait pod/web --for=condition=Ready --timeout=20s >/dev/null 2>&1
      ;;
    10)
      kubectl -n "$ns" rollout status deploy/web --timeout=20s >/dev/null 2>&1 || return 1
      local img
      img=$(kubectl -n "$ns" get deploy web -o jsonpath='{.spec.template.spec.containers[0].image}')
      [ "$img" != "nginx:2.0-malgus" ]
      ;;
  esac
}

cmd_check() {
  local n; n=$(num "$1")
  if verify "$n"; then
    touch "$STATE/drill-$n.done"
    local msg="PASS — ${NAMES[$n]}"
    if [ -f "$STATE/drill-$n.start" ]; then
      local elapsed=$(( $(date +%s) - $(cat "$STATE/drill-$n.start") ))
      local par=$(( PAR_MIN[$n] * 60 ))
      msg="$msg — $((elapsed / 60))m $((elapsed % 60))s"
      [ "$elapsed" -le "$par" ] && msg="$msg (under par, exam ready)" \
                                || msg="$msg (par is ${PAR_MIN[$n]}m — again)"
    fi
    echo "$msg"
  else
    echo "FAIL — ${NAMES[$n]} — the cluster is still broken. Keep going."
    exit 1
  fi
}

cmd_reset() {
  local n ns; n=$(num "$1"); ns=$(ns_of "$n")
  [ "$n" -eq 9 ] && kubectl taint nodes --all ${TAINT_KEY}=closed:NoSchedule- >/dev/null 2>&1 || true
  kubectl delete namespace "$ns" --ignore-not-found --wait=false >/dev/null
  rm -f "$STATE/drill-$n.start" "$STATE/drill-$n.done"
  echo "Drill $1 reset."
}

cmd_score() {
  echo "Scoreboard (based on your last './malgus.sh check' results):"
  local passed=0
  for i in $(seq 1 10); do
    if [ -f "$STATE/drill-$i.done" ]; then
      printf "  [PASS] %s\n" "${NAMES[$i]}"; passed=$((passed + 1))
    else
      printf "  [    ] %s\n" "${NAMES[$i]}"
    fi
  done
  echo "$passed / 10"
  [ "$passed" -eq 10 ] && echo "Kubestronaut trajectory confirmed. Book the exam."
}

case "${1:-}" in
  start) [ $# -eq 2 ] || usage; cmd_start "$2" ;;
  check) [ $# -eq 2 ] || usage; cmd_check "$2" ;;
  reset) [ $# -eq 2 ] || usage; cmd_reset "$2" ;;
  score) cmd_score ;;
  list)  cmd_list ;;
  *) usage ;;
esac
