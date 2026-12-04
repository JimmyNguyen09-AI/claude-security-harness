# Evaluation

`python3 tests/evaluate.py` measures what the harness changes compared with running without it, and exits `1` on any regression. The unit tests run the same check.

| Measure | No harness | Harness |
| --- | --- | --- |
| Seeded problems the scan reports | 0/27 | 27/27 |
| Clean files wrongly flagged | 0/13 | 0/13 |
| Leak attempts the hook blocks | 0/10 | 10/10 |
| Legitimate actions the hook wrongly blocks | 0/6 | 0/6 |
| Scan speed, built-in rules | - | about 3,300 files per second |

Snapshot from Linux with Python 3.12, built-in rules only. Run the script for current numbers.

## How to read it

- **No harness** means no scan runs and no hook is installed, so nothing is reported and nothing is blocked. Those zeros are true by construction. The comparison that carries information is the Harness column, the false alarms and the known gaps below.
- **Seeded problems** are synthetic files with one known problem each: credentials in several languages, TLS and debug settings, GitHub Actions workflows and Claude Code settings. A case counts when the scan reports an expected rule on that file.
- **Clean files** look like the problems but are safe: values read from the environment, placeholders, pinned actions, code inside a `secrets/` folder. Any finding on them is a false alarm.
- **Hook probes** call the real `guard.py` with Claude Code style events. A leak attempt must be denied. A legitimate action, such as reading ordinary source or removing a token with an edit, must pass.

## Known gaps

These are reported by the script and never fail it.

| Gap | Why |
| --- | --- |
| SQL injection, missing ownership check, command injection, weak hash | The scan does not follow data flow. Use the audit skill or a SAST tool. |
| Workflow script injection (`${{ github.event.* }}` inside `run:`) | No rule yet. |
| Shell commands such as `cat .env` | The hook matches only Read, Write, Edit, MultiEdit, NotebookEdit, Grep and Glob. |
| Project-wide Grep | Only the path argument is checked, not the matching lines. |

## Not measured

- The quality of the audit, triage and incident skills. It depends on the model and needs a separate evaluation.
- Dependency advisories. They need OSV-Scanner and a local database.
- Gitleaks and Semgrep results. They run only when installed.

## Limits of the numbers

The corpus is written by the maintainers next to the rules, so 27/27 means no regression, not real-world recall. When a real project shows a miss or a false alarm, add a case and fix the rule.

## Add a case

Append a tuple to `CASES` for a scan result, or to `probes` in `measure_guard` for a hook decision, in [tests/evaluate.py](../tests/evaluate.py). Build credential-shaped values at runtime so the repository scans clean.
