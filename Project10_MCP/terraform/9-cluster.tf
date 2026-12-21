resource "google_container_cluster" "primary" {
  name                     = "primary"
  location                 = "us-central1-a"
  deletion_protection      = false
  remove_default_node_pool = true
  initial_node_count       = 1

  network    = google_compute_network.main.self_link
  subnetwork = google_compute_subnetwork.private.self_link

  logging_service    = "logging.googleapis.com/kubernetes"
  monitoring_service = "monitoring.googleapis.com/kubernetes"
  networking_mode    = "VPC_NATIVE"

  # Project 9/10 labs REQUIRE NetworkPolicy enforcement. Dataplane V2
  # enforces NetworkPolicy natively (no Calico addon needed). Without this,
  # every default-deny policy in the labs silently does nothing and the
  # Gate01 preflight / Gate09 network matrix fail.
  # NOTE: changing this on an existing cluster forces cluster recreation.
  datapath_provider = "ADVANCED_DATAPATH"

  # node_locations = [
  #  "us-central1-a"
  # ]

  addons_config {
    http_load_balancing {
      disabled = true
    }

    horizontal_pod_autoscaling {
      disabled = false
    }
  }

  release_channel {
    channel = "REGULAR"
  }

  workload_identity_config {
    workload_pool = "seir-1-490120.svc.id.goog"
  }

  ip_allocation_policy {
    cluster_secondary_range_name  = "k8s-pod-range"
    services_secondary_range_name = "k8s-service-range"
  }

  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = false
    master_ipv4_cidr_block  = "172.16.0.0/28"
  }

  depends_on = [
    google_compute_subnetwork.private,
    google_compute_router_nat.nat,
    google_project_service.container
  ]
}

#   Jenkins use case
#   master_authorized_networks_config {
#     cidr_blocks {
#       cidr_block   = "10.0.0.0/18"
#       display_name = "private-subnet-w-jenkins"
#     }
#   }
