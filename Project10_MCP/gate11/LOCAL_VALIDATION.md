# Local validation

Authoring environment: Python 3.12, CrewAI 1.15.54, LangGraph 1.3.5, SQLite checkpointer 3.2.0, Pydantic 2.12.5, google-genai 3.12.0 and boto3 1.45.5. Version-locked dependencies installed in a separate venv; pip check passed. CrewAI's Pydantic <2.13 constraint required a separate version from earlier gates; earlier pins were not changed.

12 real local unittest cases passed, including:
- actual CrewAI assignment and LangGraph persistence/acknowledgement/rejection; no second provider call on review;
- interrupted node resumes after prior triage checkpoint; ambiguous call slot not retried;
- offline provider and malicious/invalid model selection degrade, preserve independent severity and deny any execution authority;
- fabricated wrong citations, wrong role codes, additional execution fields, cloud mismatches, fallback requests rejected;
- synthetic ten-gate report lineage and strict Gate10 projection, tampered evidence rejected; live-shaped mock analysis distinct from cloud inference;
- generated inference-only Job manifests, privilege and wildcard-policy drift rejected;
- actual local dashboard/Prometheus text/handoff export, invalid report rejected;
- mocked Google Gen AI and Bedrock SDK contract checks (no network model calls).

The mock validator independently reran the full suite and produced a PASS + SHA256, with five mock calls and unchanged acknowledgement. The examples folder contains generated synthetic dashboard, summary, metrics and report (not live evidence). Python/Bash syntax and parser help passed. Framework deprecation warnings were observed, not errors. The Docker image was not built here; Docker, GKE, real Vertex and Bedrock credentials were unavailable. GKE manifests, runtime DNS/IAM and real provider outputs must be validated by students. No live acceptance is claimed. No recurring collector, live cert monitor, EKS deployment, actual Jira/Slack connector, production HPA or signed audit attestation in this lab; all are later extensions.
