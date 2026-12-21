# Gate 01 — SpeechOPS

Students should be able to explain each answer out loud without the assistant.
These are illustrative answers, not a script to memorize.

### 1. Why do you validate the cloud before deploying?
I verify the intended project, cluster context, control-plane endpoint and
node provider IDs so I don't deploy to an unintended environment. The cloud
configuration determines the approved AI provider. Unknown or mismatched
environments stop the deployment.

### 2. What is the difference between WIF and Kubernetes RBAC?
WIF gives a Kubernetes workload managed access to specific Google Cloud
resources according to IAM. Kubernetes RBAC governs access to the Kubernetes
API. Authorization in one system does not automatically grant access to the
other.

### 3. Why nine namespaces?
Each represents a component boundary. Namespaces organize permissions,
quotas and NetworkPolicies; namespace names alone do not enforce isolation.

### 4. Why did you default-deny ingress and egress?
An unplanned flow is denied until a specific business or technical requirement
justifies it. I verified permitted and denied paths with actual traffic
rather than merely showing that the policies exist.

### 5. Why does a new GPU/AI workload not need an API key?
The GKE probe's particular Kubernetes identity receives short-lived Google
Cloud credentials using workload identity. The SDK uses ADC, and the IAM
binding restricts access to inference in the approved project.

### 6. Why do you restrict Google API egress and still configure IAM?
NetworkPolicy limits where traffic may go; IAM controls what the caller is
authorized to do. Google API VIPs can serve multiple APIs, so network reach
alone cannot establish least privilege.

### 7. Why is GKE the primary platform and AWS optional?
The shared application logic is cloud-portable. We keep provider and
infrastructure settings explicit, using Vertex AI Gemini for GKE and
Bedrock Claude for an approved EKS extension. We do not silently transfer
telemetry to another provider if inference fails.

### 8. How do you use Claude Code responsibly?
I use it to inspect code and suggest improvements, then review its proposed
changes and validate independently. I don't give it permission to weaken
controls, deploy without approval or see credentials.

### 9. What does a PASS in this Gate prove?
The named check has supporting evidence from this actual environment.
Live positive and negative tests are different from mock unit tests.
A hash alone does not prove evidence authenticity or compliance.

### 10. What's next?
Gate 02 establishes the private MCP application and simulated backends.
Identity, PKI, gateway and deterministic authorization will be added through
subsequent Gates.
