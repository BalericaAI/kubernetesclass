# Gate 01 — SpeechOPS
## Environment Preparation · KONG-2

**Purpose:** Demonstrate that you can explain your environment, make safe changes, diagnose failures and communicate business value. Do not recite an AI-generated answer. Show actual approved evidence.

## 1. The 30-second recruiter question

**Question:** How do you prepare a Kubernetes environment before implementing security controls?

A direction for your answer, once you have actually completed the lab:

> Before deploying, I verify the intended cluster, cloud project, endpoints and version compatibility. I inventory existing security services, confirm NetworkPolicy capability, create the approved namespaces, and test DNS from inside a workload. I run a read-only validator and retain evidence so I can demonstrate environmental readiness before implementing authorization.

Explain why a correct-looking kubeconfig context is not sufficient. Mention the cluster UID and endpoint and that the instructor correlated them to the assigned GKE environment.

## 2. Whiteboard exercise (2–3 minutes)

Draw:

```text
Existing client -> Existing Kong (discovered namespace)
                        |
                     [future PEP]
       ops          policy-system
       falcon       lindworm
       security-testing    security-observability
```

Show which components already exist and which are only future namespaces. Add Gatekeeper and the Kubernetes API as cluster governance. Mark future traffic boundaries, but do not claim they are enforced at Gate 01.

Distinguish:

- GCP project / GKE cluster / kubeconfig context
- Namespace / pod / service
- Gateway authentication / Gatekeeper admission / runtime OPA authorization
- Classification labels / actual NetworkPolicy enforcement
- DNS resolution / TCP connectivity / application authorization

## 3. Technical interview questions

| Question | What the instructor is listening for |
|---|---|
| Why verify the kube-system UID and API server in addition to the context name? | Context is an alias; avoid accidental wrong-cluster deployment; approved identity must be independently checked. |
| Why not reinstall Kong and Gatekeeper? | Existing dependencies, inventory, change management and avoiding conflicting controllers/configuration. |
| What is the difference between a Pod in Running state and a ready application Service? | Deployment replicas, readiness, EndpointSlices, and actual behavior. |
| Is NetworkPolicy effective because the YAML exists? | No; CNI must support/enforce it, traffic proof is needed in Gate 10. |
| Do namespaces and trust-level labels enforce authorization? | No; labels classify, RBAC/admission/network/application controls enforce. |
| Why test DNS from inside a Pod? | Actual workload resolution differs from administrator-machine DNS; compare answer to Service ClusterIP. |
| Why is the DNS probe not privileged and why does it lack a service-account token? | Least privilege; it only needs DNS. |
| Why distinguish kubectl auth can-i no from a failed access review? | Explicit denial is evidence, command failure is inconclusive. |
| Why is ClusterIP not an isolation policy? | Other permitted workloads may reach the service; additional enforcement is required. |
| What does an exit-zero preflight mean? | Applicable automated checks passed; namespace creation may still be pending, manual reviews are required. |
| Can SHA-256 alone prove who created the report? | No; integrity against trusted reference, not authenticity or proof of control effectiveness. |

## 4. Troubleshooting role-play

Instructor selects two or more situations. Student describes the first safe diagnostic step, expected evidence, decision to stop/continue and how to verify recovery. No destructive fault injection required.

1. Current context differs from the expected context.
2. Kong Deployment looks healthy, but its Service has no ready EndpointSlices.
3. A namespace named falcon already exists with another lab's identifier.
4. Gatekeeper is installed, but the webhook points to the wrong Service.
5. NetworkPolicy resources are accepted but the GKE configuration does not confirm support.
6. DNS logs show an answer other than the Kubernetes Service ClusterIP.
7. An authorization review cannot run due to permissions.
8. GKE auto-upgrades the server, breaking the exact version pin.

## 5. Evidence demonstration (3–5 minutes)

Student shows the final run ID and sanitized report. Select:

- One context/identity check (TM-031).
- One deployment/readiness check (TM-028).
- One DNS proof (TM-028).
- One namespace or RBAC check (TM-006 or TM-025).
- One manual review reference.

For each: state the expected result, observed result, supported conclusion and limitation. Explain why a test of the checker with mocked responses is not the same as a live environmental test.

## 6. Executive briefing

In sixty seconds, explain the business reason to implement Gate 01 rather than starting with application deployment. Discuss avoided outages, change scope, security prerequisite risks and evidence. Avoid promises of production security or formal compliance.

## 7. Proposed Gate 01 rubric (100 points)

| Criterion | Points |
|---|---:|
| Architecture and environment identity | 25 |
| Kubernetes and security controls | 25 |
| Evidence and limitations | 20 |
| Troubleshooting and safe change reasoning | 20 |
| Business communication | 10 |

Suggested pass: 80/100 with no critical misconceptions, instructor reviewed. A score is not a substitute for a failed mandatory technical check. Critical misconceptions include claiming that a context alias proves the correct environment, a namespace label enforces security, NetworkPolicy exists so isolation is proven, or the checker can safely be bypassed to use an unapproved cluster.

**SpeechOPS sign-off:** student, instructor, date, score, evidence run, corrective feedback.
