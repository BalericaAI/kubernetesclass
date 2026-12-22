# Runs `gcloud container clusters get-credentials` after apply so kubectl
# works locally. CI sets fetch_kubeconfig=false (no kubeconfig needed there).
variable "fetch_kubeconfig" {
  type    = bool
  default = true
}

resource "null_resource" "get_credentials" {
  count = var.fetch_kubeconfig ? 1 : 0

  triggers = {
    cluster_id = google_container_cluster.primary.id
  }

  provisioner "local-exec" {
    command = "gcloud container clusters get-credentials primary --zone us-central1-a --project ${var.project_id}"
  }

  depends_on = [
    google_container_cluster.primary
  ]
}

output "kubectl_command" {
  value = "kubectl get nodes"
}

output "gke_get_credentials" {
  value = "gcloud container clusters get-credentials primary --zone us-central1-a --project ${var.project_id}"
}
