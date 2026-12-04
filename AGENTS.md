# Agent guide

Claude Code plugin (`plugin/`) plus a Python scanner that uses only the standard library. Keep it free of runtime dependencies.

## Commands

```sh
python3 -B -m unittest discover -s tests -v                              # tests, including the evaluation corpus
python3 -B tests/evaluate.py                                             # with / without harness table
python3 -I -B plugin/scripts/audit.py scan --scope full --fail-on high   # this repo must scan clean
claude plugin validate . && claude plugin validate ./plugin              # needs Claude Code
```

## Layout

- `plugin/scripts/audit_core/`: `rules.py` (every built-in rule), `repository.py` (Git file selection, bounded reads), `adapters.py` (optional Gitleaks, Semgrep, OSV), `report.py` (Markdown, JSON, SARIF), `cli.py` (flags, exit codes).
- `plugin/scripts/guard.py`: the Claude Code hooks for prompts and file tools.
- `plugin/skills/`: audit, triage and incident prompts. They run only when the user invokes them.
- `tests/evaluate.py`: seeded problems, clean files and hook probes. The unit tests fail on any regression.

## Rules that are easy to break

- Reports and hook decisions carry rule metadata and paths only, never a matched value.
- Fail closed: anything not inspected makes the scan incomplete (exit 2), never clean.
- Never commit a whole credential literal, even a fake one. Split it at runtime (`"gh" + "p_" + ...`) so push protection and the self-scan stay quiet.
- A new rule needs a hit and a clean look-alike in `tests/evaluate.py`, and a row in `docs/coverage.md`.
- Keep `VERSION` in `cli.py`, `plugin/.claude-plugin/plugin.json` and `CHANGELOG.md` in sync.
