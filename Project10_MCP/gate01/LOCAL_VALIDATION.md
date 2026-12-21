# Gate 01 — author-side validation

Validated locally:
- 20 Python unit tests passed (configuration, provider detection, guard checks,
  manifest render logic, mocked evidence validation, controlled probe outcomes).
- All 45 static YAML objects parsed successfully: nine Namespace, nine
  ServiceAccount, nine ResourceQuota, nine LimitRange, nine NetworkPolicy.
- Python syntax compilation passed.

Not validated locally:
- Docker build, Artifact Registry push/pull, Kubernetes server-side admission,
  actual firewall/CNI enforcement, IAM/Terraform application or real Vertex
  inference. No GCP cluster credentials/tools were used by the author.
- Optional AWS/EKS/Bedrock live path; Gate 11 implements the provider.
- End-to-end public access, OAuth, mTLS, OpenBao, AI workflows: later Gates.

These checks are implementation-level results, not live acceptance evidence.
Use the student validation process and retain its reports. Do not mark the
Epic Done on this document alone.
