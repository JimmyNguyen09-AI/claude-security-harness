# Control matrix

| Area | Evidence to review | Passing control to verify |
| --- | --- | --- |
| Authentication | Entry points, session or token verification, service identities | The server determines identity and rejects missing, expired and invalid credentials. |
| Resource authorization | Route, service and repository policy for reads, mutations, exports and jobs | Role and ownership apply to every protected operation, including bulk and background flows. |
| Tenant isolation | Database predicates, object keys, queues and cache keys | Tenant identity comes from a trusted server-side context and constrains data access throughout the call chain. |
| User data | Schemas, DTOs, access logs, application telemetry, data exports and retention policy | Collection is limited to necessary fields, protected fields do not enter logs, and deletion covers downstream copies according to policy. |
| API keys | Configuration code, runtime credential references, Git index and CI permissions | Secrets come from a secret manager or a scoped runtime identity. Rotation and revocation can be exercised by the credential owner. |
| Build and runtime settings | Defaults, workflows, environment configuration and deployment definitions | TLS verification is enabled, debug is off in deployed environments, and job permissions are scoped to each job. |
| Dependencies | Lockfiles, supported advisory database and component inventory | The locked versions are reviewed against current advisories and upgrades are verified with the project's regular tests. |

## Built-in rules

| ID | Signal | Default severity |
| --- | --- | --- |
| SEC001–SEC004 | Recognizable private-key, GitHub, AWS and other provider credentials | High for known key or token formats, medium for an AWS access key identifier |
| SEC005 | Assignment of a non-placeholder value to a name such as `password`, `api_key`, `client_secret` or `auth_token`, anywhere on the line. An unquoted value needs a digit | Medium |
| SEC006 | Sensitive filename or directory tracked in Git | Medium |
| SEC007 | Password inside a connection URL such as `postgres://user:password@host`. Short dictionary-like defaults such as `postgres:postgres` are ignored | Medium |
| CFG001 | Python `DEBUG = True` in any form, or `.run(debug=True)` | Medium |
| CFG002 | Python `verify=False` as a keyword or attribute, or `_create_unverified_context` | High |
| CI001 | GitHub Actions token requests `write-all` | High |
| CI002 | External Actions reference using a tag or branch | Medium |
| CI003 | Workflow missing explicit top-level permissions | Low |
| CC001 | Claude Code project settings select bypass mode by default | High |
| CC002 | Claude Code project settings broadly pre-approve shell or all MCP tools | High |

Runtime behavior and compensating controls may change severity. Some findings, such as a debug default or wildcard CORS, need deployment context. The workflow checks are line-based and cover common YAML layouts. The Python check uses the standard Python parser for supported syntax. The credential patterns do not cover every provider or format. Findings from different scanners keep their rule IDs when they describe the same source location.
