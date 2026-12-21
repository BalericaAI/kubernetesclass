# Optional EKS target

The shared base is portable Kubernetes YAML. This directory intentionally contains no
active EKS deployment. Gate 01 accepts GKE only; the optional EKS overlay requires
an approved EKS cluster, ECR digest, enforced NetworkPolicies, AWS Pod Identity or
IRSA, region-specific Claude model or inference profile, and explicit Bedrock IAM
permissions. Do not bypass cloud detection or the GKE live test to mark this passed.
The Bedrock provider is implemented in Gate 11. No automatic cross-cloud fallback.
