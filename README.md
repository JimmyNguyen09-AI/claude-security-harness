# Claude Security Harness

A Claude Code plugin and local scanner for defensive source review. It helps teams find exposed credentials, inspect authorization and tenant boundaries, trace user data, and triage dependency and configuration findings.

The Python scanner and Claude Code hooks run locally. The Claude skills interpret source or a redacted report using the model provider configured in Claude Code. The GitHub Action runs the Python scanner without a model account.

## Quick start

Use Linux, macOS, or WSL with Git 2.36+, Python 3.11+ and Claude Code 2.1.332+ for the plugin. Python and Git are enough for the default scanner.

From the application repository, set `HARNESS` to the absolute path of your harness checkout and run:

```sh
python3 -I -B "$HARNESS/plugin/scripts/audit.py" doctor
python3 -I -B "$HARNESS/plugin/scripts/audit.py" scan --scope diff
```

Start a read-only Claude Code audit session:

```sh
claude --restricted --tools "Read,Glob" --disallowedTools "mcp__*" \
  --strict-mcp-config --mcp-config '{"mcpServers":{}}' \
  --plugin-dir "$HARNESS/plugin"
```

In that session, run `/security-harness:audit authorization and tenant isolation`. To triage scanner output, save a JSON or SARIF report in the application repository and pass its relative path to `/security-harness:triage`. Use `/security-harness:incident` with a redacted incident description to draft a response plan.

To enable the plugin for your usual Claude Code sessions, add the local marketplace and install it:

```sh
claude plugin marketplace add "$HARNESS"
claude plugin install security-harness@claude-security-harness --scope user
```

Start a new session after installation. In that mode Claude Code uses your usual tool permissions and the plugin's credential hooks. The hooks cover Read, Write, Edit, MultiEdit, NotebookEdit, Grep and Glob only, so a shell command can still read a secret. Use the restricted command above for an audit that only exposes read tools. See the [security model](docs/security-model.md).

## Scan modes

| Mode | Input |
| --- | --- |
| `diff` | Current versions of files changed against HEAD, staged or unstaged edits, and untracked files Git does not ignore. Add `--base origin/main` to include committed branch changes from the merge base. |
| `staged` | Changed blobs from the Git index, even when the working copy has been edited again. Use it before committing. |
| `full` | Tracked files and untracked files Git does not ignore in the current worktree. Use it for an initial inventory or a scheduled review. |

```sh
python3 -I -B "$HARNESS/plugin/scripts/audit.py" scan --scope staged --fail-on high
python3 -I -B "$HARNESS/plugin/scripts/audit.py" scan --scope diff --base origin/main --format json
python3 -I -B "$HARNESS/plugin/scripts/audit.py" scan --scope full --format sarif > security.sarif
```

Exit `0` means the scan completed and no finding met the chosen gate. The default `--fail-on none` reports findings without gating. Exit `1` means a finding met the threshold. Exit `2` means the command or scan was incomplete. Reports contain rule metadata, relative paths, line numbers, and coverage counts. Markdown is the default, with JSON and SARIF available for automation.

## Coverage

| Area | Available controls |
| --- | --- |
| Secrets | Local patterns for common credential formats, hardcoded literals and tracked sensitive files. Gitleaks adds provider-specific rules. |
| Authorization | The audit skill traces authentication, role enforcement, resource ownership, tenant scoping, service boundaries and background jobs through source. |
| User data | The audit skill follows serialization, logging, telemetry, retention, exports and deletion. Semgrep CE adds focused JavaScript and TypeScript checks. |
| Configuration | Built-in checks for selected Python debug and TLS patterns, GitHub Actions token defaults and unpinned action references, and overly broad Claude Code permissions. |
| Dependencies | Optional OSV-Scanner checks supported lockfiles against a local advisory database. |

For detailed coverage and interpretation, see the [control matrix](docs/coverage.md). For measured results with and without the harness, and the known gaps, see the [evaluation](docs/evaluation.md). For offline scanners, CI adoption, Git history review, and release setup, see the [operations guide](docs/operations.md).

## Project

Read [CONTRIBUTING.md](CONTRIBUTING.md) to run tests and [SECURITY.md](SECURITY.md) to report an issue privately. This project is licensed under [Apache 2.0](LICENSE). Design references are listed in the [operations guide](docs/operations.md).
