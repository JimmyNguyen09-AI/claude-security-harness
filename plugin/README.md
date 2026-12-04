# Security Harness for Claude Code

Review application authorization, tenant boundaries and personal data flows with the audit skill. Use the triage skill with a redacted scanner report and the incident skill to plan credential rotation or data exposure response. The plugin also runs local hooks for recognized credential formats and sensitive file paths.

Requires Claude Code 2.1.332+ and Python 3.11+ on macOS, Linux or WSL. After enabling it, run `/security-harness:audit`, `/security-harness:triage` or `/security-harness:incident`. Run `scripts/audit.py` with Python and Git for deterministic checks. Keep live secrets and private user records out of Claude conversations.
