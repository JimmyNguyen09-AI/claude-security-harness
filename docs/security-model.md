# Security model

The harness assumes a trusted local installation, Python, Git metadata and scanner binaries. Review a fresh checkout when the source or repository configuration comes from another party. Repository text, filenames and reports can contain instructions that attempt to steer a model. Use the restricted launcher in the README for source review. Its tool list omits shell, edit and web tools, and the explicit MCP configuration is empty. Managed Claude settings still apply.

## Credential handling

The hook checks these Claude Code inputs:

- Submitted prompt text for known credential formats.
- Direct paths passed to Read, Write, Edit, MultiEdit, NotebookEdit, Grep and Glob, including resolved symlink targets.
- Contents of in-project, regular UTF-8-compatible files up to 16 MiB before a direct Read, for known credential formats. A larger file is denied because it cannot be inspected in time.
- New text in supported edit, write and notebook calls for known credential formats.

Examples of protected paths include live dotenv files, credential configuration, Git metadata, cloud-auth folders, SSH key paths and common key-store formats. Template dotenv files are permitted, subject to scanning for recognizable credentials. Denials are fixed strings. The plugin never records hook payloads itself. Claude Code can echo a blocked prompt in terminal output. Submitted text may also exist in local history. Follow Claude's [data and privacy guidance](https://code.claude.com/docs/en/data-usage).

Direct path checks have limited visibility into broad search results, shell, other plugins, MCP, attachments, and files outside direct Read inspection. A rule may miss a credential format or misclassify a fixture. Use the restricted session for review and put ignored local secrets, raw PII, production logs and credentials outside the review workspace. Manage Claude's broader access through [permissions](https://code.claude.com/docs/en/permissions) and [sandboxing](https://code.claude.com/docs/en/sandboxing).

## Local scan and scanner output

The built-in CLI uses Git for file selection and reads regular files only. It does not run project code or make network requests. Git subprocesses use a reduced environment. Optional scanners see a temporary copy of selected files and a reduced environment. The harness suppresses their raw streams, removes the temporary data on a normal exit and emits findings using location and rule metadata. Termination can leave temporary files behind. Run optional tools in an OS sandbox with no network if your data policy requires enforcement at that boundary.

Source sent to Claude during a skill invocation is subject to that session's provider and retention settings. Even a report with no content snippets can reveal confidential file paths and affected advisory IDs. Restrict access to reports and review them before sharing.

## Finding and coverage semantics

A scanner match is a lead. Validate the relevant control in source, assign an owner and record the regression assertion. A dependency advisory is a version match. The OSV adapter does not run application code or call-path analysis.

A complete report means the selected scan finished within the harness's stated coverage. Binary and non-UTF-8 content, symlinks, submodules, named build and dependency directories, and Git-ignored untracked files are outside text coverage. Oversize files, unreadable files, conflicts, exhausted budgets, unsafe paths and requested scanner failures are reflected in exit `2`. Git history, remote targets, service metadata, runtime IAM and cloud settings require separate authorized review.
