# Project 10 (kubernetesclass/Project10_MCP) infrastructure prerequisites.
# Gate01 consumes these but deliberately does not create them:
#   1. An Artifact Registry Docker repository (probe/MCP/gate11 images).
#   2. Private Google API DNS + route (private.googleapis.com VIP),
#      because the Gate09 Vertex-only egress policy allows ONLY
#      199.36.153.8/30 — public googleapis.com IPs would be blocked.
#   3. The narrow inference-only IAM role bound to the dedicated
#      Workload Identity principal ns/p10-observability/sa/vertex-probe-sa
#      (from gate01/terraform/vertex-probe-iam.tf.example).
# NetworkPolicy enforcement itself is enabled on the cluster in
# 9-cluster.tf via datapath_provider = "ADVANCED_DATAPATH".

data "google_project" "current" {
  project_id = var.project_id
}

# ---------------------------------------------------------------------------
# 1. Artifact Registry
# ---------------------------------------------------------------------------

resource "google_project_service" "artifactregistry" {
  project            = var.project_id
  service            = "artifactregistry.googleapis.com"
  disable_on_destroy = false
}

resource "google_artifact_registry_repository" "project10" {
  project       = var.project_id
  location      = var.region
  repository_id = "project10"
  description   = "Project 10 lab images (probe, MCP, gate11 intel)"
  format        = "DOCKER"

  depends_on = [google_project_service.artifactregistry]
}

# The GKE node service account pulls images from Artifact Registry.
# roles/storage.objectViewer (in 11-serviceaccount.tf) only covers legacy
# GCR buckets; Artifact Registry needs its own reader role or pulls 403.
resource "google_project_iam_member" "kubernetes_artifactregistry" {
  project = var.project_id
  role    = "roles/artifactregistry.reader"
  member  = "serviceAccount:${google_service_account.kubernetes.email}"
}

# ---------------------------------------------------------------------------
# 2. Private Google API access: DNS zone + VIP route
#    googleapis.com resolves to 199.36.153.8/30 inside the VPC so the
#    Vertex-only NetworkPolicy egress (Gate01 google_api_cidr) matches.
# ---------------------------------------------------------------------------

resource "google_project_service" "dns" {
  project            = var.project_id
  service            = "dns.googleapis.com"
  disable_on_destroy = false
}

resource "google_dns_managed_zone" "private_googleapis" {
  project    = var.project_id
  name       = "private-googleapis"
  dns_name   = "googleapis.com."
  visibility = "private"

  private_visibility_config {
    networks {
      network_url = google_compute_network.main.id
    }
  }

  depends_on = [google_project_service.dns]
}

resource "google_dns_record_set" "private_googleapis_a" {
  project      = var.project_id
  managed_zone = google_dns_managed_zone.private_googleapis.name
  name         = "private.googleapis.com."
  type         = "A"
  ttl          = 300
  rrdatas      = ["199.36.153.8", "199.36.153.9", "199.36.153.10", "199.36.153.11"]
}

resource "google_dns_record_set" "private_googleapis_cname" {
  project      = var.project_id
  managed_zone = google_dns_managed_zone.private_googleapis.name
  name         = "*.googleapis.com."
  type         = "CNAME"
  ttl          = 300
  rrdatas      = ["private.googleapis.com."]
}

# Explicit route for the VIP range. Private Google Access handles the hop,
# but an explicit route keeps behavior predictable if default routes change.
resource "google_compute_route" "private_googleapis" {
  project          = var.project_id
  name             = "private-googleapis"
  network          = google_compute_network.main.name
  dest_range       = "199.36.153.8/30"
  next_hop_gateway = "default-internet-gateway"
  priority         = 900
}

# ---------------------------------------------------------------------------
# 3. Inference-only Workload Identity for the Gate01 Vertex probe
#    (adapted from Project10_MCP/gate01/terraform/vertex-probe-iam.tf.example)
# ---------------------------------------------------------------------------

resource "google_project_iam_custom_role" "project10_vertex_probe" {
  project     = var.project_id
  role_id     = "project10VertexProbe"
  title       = "Project 10 Gemini inference probe"
  description = "Only inference for the lab smoke test"
  permissions = ["aiplatform.endpoints.predict"]
}

resource "google_project_iam_member" "project10_vertex_probe" {
  project = var.project_id
  role    = google_project_iam_custom_role.project10_vertex_probe.name
  member  = "principal://iam.googleapis.com/projects/${data.google_project.current.number}/locations/global/workloadIdentityPools/${var.project_id}.svc.id.goog/subject/ns/p10-observability/sa/vertex-probe-sa"
}
