variable "project_id" {
  type    = string
  default = "seir-1-490120"
}
variable "region" {
  default = "us-central1"
}

resource "google_project_service" "vertex_ai" {
  project = var.project_id
  service = "aiplatform.googleapis.com"

  # Shared project API: tearing down the lab must not switch it off.
  disable_on_destroy = false
}

resource "google_project_service" "logging" {
  project = var.project_id
  service = "logging.googleapis.com"

  # Shared project API: tearing down the lab must not switch it off.
  disable_on_destroy = false
}

resource "google_service_account" "vertex_agent" {
  account_id   = "vertex-gke-agent"
  display_name = "Vertex GKE Agent Service Account"
}

resource "google_project_iam_member" "vertex_user" {
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${google_service_account.vertex_agent.email}"
}

resource "google_project_iam_member" "logging_viewer" {
  project = var.project_id
  role    = "roles/logging.viewer"
  member  = "serviceAccount:${google_service_account.vertex_agent.email}"
}

resource "google_project_iam_member" "artifact_registry_reader" {
  project = var.project_id
  role    = "roles/artifactregistry.reader"
  member  = "serviceAccount:${google_service_account.vertex_agent.email}"
}


resource "google_service_account_iam_member" "workload_identity_link" {
  service_account_id = google_service_account.vertex_agent.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:seir-1-490120.svc.id.goog[default/vertex-agent-ksa]"
}
