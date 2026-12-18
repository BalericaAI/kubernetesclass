# Agentic AI on Kubernetes

> *"We're not building AI. We're building a system that uses AI to make decisions."*

Welcome to the agentic track. Up to now the class has been about running
**workloads** on Kubernetes. This track is about running **agents** — programs
that look at a situation, reason about it (with an LLM as the reasoning step),
decide, act, and check their work.

The mantra for every lab in here:

> **The AI is not Kubernetes. The AI is not magic. The AI is a reasoning step
> inside a normal cloud-native system.** Your code is the agent. Vertex AI is
> the reasoning engine. Kubernetes is the environment.

---

## What's in here

Everything lives under [`laba/`](laba/):

| Piece | Start here | What you build |
|---|---|---|
| **Lab 1A — Log Investigator** | [`laba/walkthru.md`](laba/walkthru.md) | A single agent on GKE that reads a broken app's logs, asks Gemini (via Vertex AI) for a diagnosis, and decides whether to restart the deployment. Workload Identity, RBAC, the whole thing. |
| **Lab 1C — MCP Gateway** | [`laba/mcp/introduction.md`](laba/mcp/introduction.md), then [`laba/mcp/walkthru.md`](laba/mcp/walkthru.md) | A Model Context Protocol server exposing kubectl tools (`get_pods`, `get_logs`, `restart_deployment`) behind an **mTLS nginx gateway**. Agents prove machine identity with client certificates — Zero Trust, not network trust. |
| **Telemetry Correlation Agent** | [`laba/mcp/telemetry-agent-walkthru.md`](laba/mcp/telemetry-agent-walkthru.md) | A CronJob agent that authenticates through the gateway, correlates security events, risk-scores them, and enriches findings with live cluster state. |
| **Multi-agent security layer** | [`laba/highlevel_architecture.md`](laba/highlevel_architecture.md), [`laba/namespace_architecture.md`](laba/namespace_architecture.md) | Observer, Guardian, Cert-Guardian, and Aggregator agents plus Falco/Trivy/Prowler feeds — the AI SOC picture. |
| **DGC — Deterministic Governance Core** | [`laba/dgc/explanation.md`](laba/dgc/explanation.md) | Why the AI *proposes* and deterministic policy *decides*. Schemas, decision/policy/execution engines. Read [`laba/dgc/dgc_vs_mcp.md`](laba/dgc/dgc_vs_mcp.md) so you never confuse the two. |

Supporting reading: [`laba/explanation.txt`](laba/explanation.txt) (what agentic
AI actually is, no nonsense), [`laba/mcp/security.md`](laba/mcp/security.md),
[`laba/mcp/api_gateway_comparision.md`](laba/mcp/api_gateway_comparision.md),
and [`laba/openssl_install.md`](laba/openssl_install.md) **before** cert day —
it saves you from the Git Bash `-subj` nightmare.

## Folder map

```
laba/
├── walkthru.md            # Lab 1A: Vertex AI log investigator (start here)
├── mcp/                   # Lab 1C: MCP concepts + gateway walkthrus
├── dgc/                   # Deterministic Governance Core (engines + schemas)
├── python/                # Every agent: agent.py, mcp-server.py, observers,
│                          # guardians, correlation + mapping agents
├── yaml/                  # All manifests: namespaces, RBAC, NetworkPolicies,
│                          # gateway, agents, Falco/Trivy/Prowler
├── docker/                # One Dockerfile per agent (no file extension!)
├── bash/                  # LoadBalancer helper scripts
└── terraform/             # GCP IAM for Workload Identity
```

## Prerequisites

- A GKE cluster and a GCP project with the **Vertex AI** and **Cloud Logging**
  APIs enabled (Lab 1A's Terraform does this: [`laba/terraform/vertex-agent-iam.tf`](laba/terraform/vertex-agent-iam.tf)).
- Everywhere you see `PROJECT_ID` — in YAML, Python, Dockerfiles — replace it
  with *your* project ID. The grader (me) has seen `gcr.io/PROJECT_ID/...`
  in way too many submissions.
- `openssl` that actually works — see [`laba/openssl_install.md`](laba/openssl_install.md).

## Order of operations

1. Read `laba/explanation.txt`, then do **Lab 1A** end to end.
2. Read the MCP intro + architecture docs, then build the **gateway** (Lab 1C).
3. Swap the echo backend for the **real MCP server** and hit `/tools` with your
   client cert.
4. Add the **telemetry correlation agent** and watch it authenticate with a
   certificate instead of a password.
5. Read the **DGC** docs and understand why the AI never gets the last word.
