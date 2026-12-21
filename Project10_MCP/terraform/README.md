# Project 10 — GCP Terraform

Complete GCP infrastructure for the Project 10 lab, copied from
[BalericaAI/tf_demo](https://github.com/BalericaAI/tf_demo) (GCP root files
only; the AWS `class5/` material stays in that repo). Files are numbered in
apply/dependency order.

| File | Creates |
|---|---|
| `0-authentication.tf` | Google provider (project, region) |
| `1-backend.tf` | GCS state backend (`illinitf` bucket) + demo disk |
| `2-vpc.tf` | Required APIs and the `main` VPC (plus the `sidechica` class-demo VPC) |
| `3-subnets.tf` | Private subnet with pod/service secondary ranges |
| `4-router.tf` / `5-nat.tf` | Cloud Router and NAT for the private nodes |
| `6-firewall.tf` | Lab SSH/HTTP firewall rules |
| `7-compute.tf` | Two optional class demo VMs |
| `8-outputs.tf` | VM outputs |
| `9-cluster.tf` | Private GKE cluster: VPC-native, Workload Identity, **Dataplane V2** (NetworkPolicy enforcement — required by Gates 01 and 09) |
| `10-nodepool.tf` | General pool (autoscaling 1–3) and tainted spot pool |
| `11-serviceaccount.tf` | Node service account and baseline IAM |
| `12-runtime.tf` | kubeconfig convenience (`get-credentials`) |
| `13-vertex-agent-iam.tf` | Vertex AI API + the `vertex-gke-agent` demo identity |
| `14-project10-lab.tf` | Gate01 prerequisites: Artifact Registry repo + node pull IAM, private `googleapis.com` DNS/VIP route (199.36.153.8/30), and the `project10VertexProbe` role bound to `ns/p10-observability/sa/vertex-probe-sa` |

## Before you apply

1. The GCS backend bucket in `1-backend.tf` must already exist — Terraform
   cannot create its own backend. Create your own bucket and change the name.
2. Change the project id in `0-authentication.tf` (and the `project_id`
   variable default in `13-vertex-agent-iam.tf`) to your own GCP project.
3. Review the plan: these files include class demo extras (second VPC, demo
   VMs, demo disk) that the Kubernetes lab itself does not need.
4. After apply, continue with [Gate01](../gate01/README.md): the cluster,
   Artifact Registry, private Google API DNS and probe IAM created here are
   exactly what its preflight checks consume.

Keep state, credentials and `terraform.tfvars` out of Git. No service
account JSON keys are needed anywhere in this lab — Workload Identity
Federation covers the in-cluster identities.
