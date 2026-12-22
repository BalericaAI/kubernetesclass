#!/usr/bin/env bash
# One-time bootstrap: lets GitHub Actions in BalericaAI/kubernetesclass run
# Terraform against GCP through Workload Identity Federation (no JSON keys).
#
# Creates two service accounts:
#   tf-planner  read-only (incl. state); any workflow job in this repo
#   tf-applier  can create the lab; ONLY jobs in the GitHub "production"
#               environment (which requires a reviewer's approval)
#
# Idempotent: re-running skips what already exists. Run it with an account
# that is Owner on the project. Kept outside Terraform on purpose: the
# pipeline cannot create the identity it authenticates with.
set -euo pipefail

PROJECT_ID="${PROJECT_ID:-seir-1-490120}"
STATE_BUCKET="${STATE_BUCKET:-illinitf}"
GITHUB_REPO="${GITHUB_REPO:-BalericaAI/kubernetesclass}"
GITHUB_REPO_ID="${GITHUB_REPO_ID:-1121865633}"       # immutable, survives renames
GITHUB_OWNER_ID="${GITHUB_OWNER_ID:-212149723}"
POOL="github-kubernetesclass"
PROVIDER="github"

PROJECT_NUMBER="$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')"
POOL_PATH="projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL}"
PLANNER="tf-planner@${PROJECT_ID}.iam.gserviceaccount.com"
APPLIER="tf-applier@${PROJECT_ID}.iam.gserviceaccount.com"

gcloud services enable iamcredentials.googleapis.com sts.googleapis.com --project "$PROJECT_ID"

gcloud iam workload-identity-pools describe "$POOL" --project "$PROJECT_ID" --location global >/dev/null 2>&1 ||
  gcloud iam workload-identity-pools create "$POOL" --project "$PROJECT_ID" --location global \
    --display-name "GitHub kubernetesclass"

gcloud iam workload-identity-pools providers describe "$PROVIDER" --project "$PROJECT_ID" \
  --location global --workload-identity-pool "$POOL" >/dev/null 2>&1 ||
  gcloud iam workload-identity-pools providers create-oidc "$PROVIDER" --project "$PROJECT_ID" \
    --location global --workload-identity-pool "$POOL" \
    --issuer-uri "https://token.actions.githubusercontent.com" \
    --attribute-mapping "google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.repository_id=assertion.repository_id,attribute.environment=assertion.environment,attribute.ref=assertion.ref" \
    --attribute-condition "assertion.repository_id == '${GITHUB_REPO_ID}' && assertion.repository_owner_id == '${GITHUB_OWNER_ID}'"

for sa in tf-planner tf-applier; do
  gcloud iam service-accounts describe "${sa}@${PROJECT_ID}.iam.gserviceaccount.com" --project "$PROJECT_ID" >/dev/null 2>&1 ||
    gcloud iam service-accounts create "$sa" --project "$PROJECT_ID" --display-name "Terraform ${sa#tf-} (GitHub Actions)"
done

bind_project() { # $1 = sa email, rest = roles
  local sa="$1"; shift
  for role in "$@"; do
    gcloud projects add-iam-policy-binding "$PROJECT_ID" --member "serviceAccount:${sa}" \
      --role "$role" --condition None --quiet >/dev/null
  done
}

# Planner: read everything the config touches (incl. IAM policies).
bind_project "$PLANNER" roles/viewer roles/iam.securityReviewer

# Applier: exactly the admin areas the lab's Terraform manages.
# NOTE: projectIamAdmin can grant any role, so tf-applier is effectively
# project-owner-equivalent. That is why it is gated to the production env.
bind_project "$APPLIER" \
  roles/container.admin \
  roles/compute.networkAdmin \
  roles/dns.admin \
  roles/artifactregistry.admin \
  roles/serviceusage.serviceUsageAdmin \
  roles/iam.serviceAccountAdmin \
  roles/iam.serviceAccountUser \
  roles/iam.roleAdmin \
  roles/resourcemanager.projectIamAdmin \
  roles/viewer

# State: applier reads/writes and locks; planner can only read
# (PR plans run with -lock=false, so a PR can never rewrite state).
gcloud storage buckets add-iam-policy-binding "gs://${STATE_BUCKET}" \
  --member "serviceAccount:${APPLIER}" --role roles/storage.objectAdmin >/dev/null
gcloud storage buckets add-iam-policy-binding "gs://${STATE_BUCKET}" \
  --member "serviceAccount:${PLANNER}" --role roles/storage.objectViewer >/dev/null

# Who may impersonate whom.
gcloud iam service-accounts add-iam-policy-binding "$PLANNER" --project "$PROJECT_ID" \
  --role roles/iam.workloadIdentityUser \
  --member "principalSet://iam.googleapis.com/${POOL_PATH}/attribute.repository/${GITHUB_REPO}" >/dev/null

gcloud iam service-accounts add-iam-policy-binding "$APPLIER" --project "$PROJECT_ID" \
  --role roles/iam.workloadIdentityUser \
  --member "principal://iam.googleapis.com/${POOL_PATH}/subject/repo:${GITHUB_REPO}:environment:production" >/dev/null

echo
echo "Set these GitHub repository variables (Settings > Secrets and variables > Actions > Variables):"
echo "  GCP_WIF_PROVIDER = ${POOL_PATH}/providers/${PROVIDER}"
echo "  GCP_PLANNER_SA   = ${PLANNER}"
echo "  GCP_APPLIER_SA   = ${APPLIER}"
