# Operations guide

## Optional scanners

Place the upstream tools on a trusted PATH outside the repository being scanned. Run `doctor` to inspect availability. The local adapters use Gitleaks v8, Semgrep CE and OSV-Scanner v2 respectively.

```sh
python3 -I -B "$HARNESS/plugin/scripts/audit.py" scan --scope full --gitleaks --semgrep
python3 -I -B "$HARNESS/plugin/scripts/audit.py" scan --scope full --osv-cache /path/to/osv-db
```

The Semgrep pack is local and covers selected JavaScript and TypeScript CORS, TLS and request logging patterns. Gitleaks uses upstream rules with redacted output and ignores inline suppressions. The OSV adapter reads supported lockfiles from the selected Git scope. Populate the cache with upstream database ZIPs using the [OSV offline setup](https://google.github.io/osv-scanner/usage/offline-mode/) before using it. Keep the cache current. The adapter disables call analysis, retains advisory IDs and maps unknown severity to medium. Use a full scan to include unchanged lockfiles.

For a large worktree, narrow a run with one or more literal repository-relative `--path` arguments. Raise the default 2 MiB per-file limit with `--max-file-bytes` when a specific source file or lockfile needs review. Each scan has a cumulative 128 MiB read budget and a 10,000-file selection limit.

For history review after a leak, use Gitleaks to scan Git history from a restricted local checkout. Keep history reports with your security team. [Gitleaks usage](https://github.com/gitleaks/gitleaks#usage)

## Pull request integration

Use the composite action pinned to a full commit SHA after publishing this repository. The runner needs Python 3.11+ and Git 2.36+. Review from a normal `pull_request` workflow with `contents: read`, use checkout with credential persistence disabled, and avoid secrets in a job scanning untrusted source. For diff scope, fetch the history needed to resolve the merge base. The action refuses `scope: diff` without `base`, because a clean checkout would otherwise select no files and pass. [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use)

Add this step after checkout, replacing the commit placeholder with a reviewed full SHA:

```yaml
- name: Audit changed source
  id: security
  uses: JimmyNguyen09-AI/claude-security-harness@FULL_COMMIT_SHA
  with:
    scope: diff
    base: ${{ github.event.pull_request.base.sha }}
    fail-on: high
```

The action returns `steps.security.outputs.sarif`. Keep it within the job unless your project has approved sharing it. If using code scanning, configure a dedicated SARIF upload step and only grant the required write permission to the upload job or workflow. [GitHub SARIF upload guide](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)

Local pre-commit integration can call the CLI with `--scope staged --fail-on high`. If a repository intentionally contains test credentials or existing findings, use an initial review period and choose the gate level based on confirmed impact. Run targeted source review for newly changed auth, access policy, PII flows or deployment settings.

## Publish a release

Run the tests and both plugin validators documented in [CONTRIBUTING.md](../CONTRIBUTING.md). Review the Git tree before publishing, enable private vulnerability reporting, and tag the audited commit. Keep the changelog, CLI version and plugin manifest version in sync. After publishing, users can use `claude plugin marketplace add JimmyNguyen09-AI/claude-security-harness` and then `claude plugin install security-harness@claude-security-harness`.

## Design references

- Plugin packaging, restricted mode and hook behavior. [Claude Code manifest reference](https://code.claude.com/docs/en/plugins/manifest-reference) · [CLI reference](https://code.claude.com/docs/en/cli-reference) · [Hooks reference](https://code.claude.com/docs/en/hooks)
- Evidence-led review and repeated triage of findings. [Anthropic Claude Security](https://github.com/anthropics/claude-plugins-official/tree/main/plugins/claude-security) · [Trail of Bits Skills](https://github.com/trailofbits/skills)
- Application control categories. [OWASP ASVS](https://asvs.owasp.org/)
- Local scanner integrations. [Gitleaks](https://github.com/gitleaks/gitleaks) · [Semgrep CLI](https://docs.semgrep.dev/cli-reference) · [OSV-Scanner](https://google.github.io/osv-scanner/usage/scan-source/)
