# Claude Code exercise (development, not operations)

Launch Claude Code from gate10 using the instructor-approved setup. Keep Secrets outside Claude-readable paths and use restrictive approvals; CLAUDE.md is guidance, not a security sandbox. Work on the synthetic fixture only. Vertex/Gemini remains the lab runtime provider; this development assistant is not Bedrock fallback.

Ask each prompt individually, review diffs, then explain the answer without AI.

1. "Read CLAUDE.md and the public code only. Identify three trust boundaries, controls and residual risks. Do not run commands."
2. "Trace F20 from the synthetic tool proposal through Pydantic, OPA request, denial and downstream call count. Explain why a prompt is not authority."
3. "Propose a new fixture case for duplicate JWT credentials or wrong issuer using the existing locally signed fixture token. First explain expected reason and expected backend call count. No external endpoint."
4. "Draft the test and matching threats.json entry as a reviewable patch. No change to deployment controls or validator expectations. Show me how to run the synthetic suite locally."
5. "Compare fixture vs live report fields from a sanitized copy only. What cannot be proven yet? Propose one future control, evidence and owner."

Required student artifact: own explanation, reviewed diff, test output and updated traceability entry in their branch. Never give Claude Code unrestricted deployment permission or tokens. Instructor evaluates whether student can reproduce the reasoning unaided.
