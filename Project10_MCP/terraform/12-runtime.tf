# Fetch kubeconfig after apply (run it yourself; not done inside Terraform
# so local and CI runs produce identical plans):
#   gcloud container clusters get-credentials primary --zone us-central1-a --project seir-1-490120

output "kubectl_command" {
  value = "kubectl get nodes"
}

output "gke_get_credentials" {
  value = "gcloud container clusters get-credentials primary --zone us-central1-a --project ${var.project_id}"
}
