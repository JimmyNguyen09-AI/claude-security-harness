# Contributing

Use Python 3.11 or newer and Git 2.36 or newer on Linux or macOS.

```sh
python3 -B -m unittest discover -s tests -v
python3 -B tests/evaluate.py
python3 -I -B plugin/scripts/audit.py scan --scope full --fail-on high
claude plugin validate .
claude plugin validate ./plugin
```

Run `python3 -B tests/smoke_claude.py` to exercise the prompt hook with the installed Claude CLI. The integration tests pick up optional scanners from PATH and use a synthetic offline OSV database.

Use synthetic values, generated inside a temporary directory, for credential and authorization fixtures. When adding a rule, add a case that matches and a clean look-alike to `tests/evaluate.py`, and keep the check that output contains only rule metadata and location. See [docs/evaluation.md](docs/evaluation.md). Keep new optional integrations opt-in. Update the coverage documentation for any new input, scope, or known blind spot.

Use a pull request to propose changes. Review shell, subprocess, permission and report changes as security-sensitive code. See [SECURITY.md](SECURITY.md) for private disclosure.
