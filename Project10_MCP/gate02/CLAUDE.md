# Project 10 Gate 02 development rules

- Default to read-only reasoning and planning. No live cluster/cloud edits,
  no network exposure, no credentials, and no secrets in prompts/logs.
- Explicitly separate type validation, network isolation and authorization.
- Only synthetic Falcon and Lindworm operations; never translate a restart
  request into a real kubectl action or permit arbitrary URLs or commands.
- GKE is active; no Bedrock, Vertex or LangGraph runtime work at this Gate.
- Preserve Gate 01 namespace baseline and exact approved narrow policies.
- Ask the human before changing files or running commands. Never alter evidence
  to pass checks. Unit tests are not live acceptance.
