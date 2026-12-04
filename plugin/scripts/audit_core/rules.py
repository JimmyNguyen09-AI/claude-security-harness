"""Local checks. Findings contain rule metadata and locations only."""

import ast
import json
import re
from dataclasses import dataclass
from pathlib import PurePosixPath

LEVELS = ("info", "low", "medium", "high", "critical")


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    title: str
    remediation: str


@dataclass(frozen=True)
class Hit:
    rule: Rule
    line: int
    source: str = "builtin"


SECRET_RULES = (
    (Rule("SEC001", "high", "Private-key material", "Remove the key, replace it and revoke the old key where supported."),
     re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    (Rule("SEC002", "high", "GitHub token", "Revoke the token, issue a scoped replacement and use a secret store."),
     re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})(?![A-Za-z0-9_])")),
    (Rule("SEC003", "medium", "AWS access key identifier", "Check for a paired secret and replace or revoke affected AWS credentials."),
     re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    (Rule("SEC004", "high", "Provider API token", "Revoke and replace the token and load its replacement from a secret store."),
     re.compile(r"(?<![\w-])(?:sk-ant-[A-Za-z0-9_-]{30,255}|sk-(?:proj-|svcacct-)[A-Za-z0-9_-]{24,255}|AIza[A-Za-z0-9_-]{35}|xox[baprs]-[A-Za-z0-9-]{18,255}|(?:sk|rk)_live_[A-Za-z0-9]{16,255})(?![\w-])")),
)

LITERAL_RULE = Rule("SEC005", "medium", "Credential-like literal", "Verify whether this is a credential and load live values from a secret store.")
URL_RULE = Rule("SEC007", "medium", "Password in connection URL", "Move the password out of the URL and load it from a secret store.")
URL_PASSWORD = re.compile(r"""\b[a-z][a-z0-9+.-]*://[^\s:/@'"]+:(?P<value>[^\s:/@'"${}<>%]{8,200})@""", re.I)
# Matches the name anywhere on the line, so `const apiKey = ...` and `self.password = ...` are found too.
LITERAL = re.compile(
    r"""(?:api[_-]?key|(?:access|auth|bearer|refresh)[_-]?token|client[_-]?secret|jwt[_-]?secret|"""
    r"""secret[_-]?(?:access[_-]?)?key|passw(?:or)?d)["']?\s*[:=]\s*"""
    r"""(?P<quote>["']?)(?P<value>[A-Za-z0-9_./+@%!=-]{16,200})(?P=quote)\s*(?:[,;]|#.*|$)""",
    re.I,
)
PLACEHOLDER = re.compile(r"^(?:change[-_]?me|replace|example|placeholder|your[-_]|dummy|fake|test[-_]|redacted)", re.I)
SAFE_ENV_SUFFIXES = frozenset({"example", "sample", "template", "dist"})
PRIVATE_NAMES = frozenset({"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".netrc", ".npmrc", ".pypirc",
                           ".git-credentials", ".envrc", "credentials.json", "secrets.json"})
PRIVATE_SUFFIXES = frozenset({".key", ".pem", ".p12", ".pfx", ".keystore", ".tfstate", ".tfstate.backup"})
PRIVATE_DIRS = frozenset({".git", ".aws", ".ssh", ".gnupg", ".kube", ".azure"})
# shortcut: only these suffixes may be read inside a secrets/ folder, add a language when someone reports it.
CODE_SUFFIXES = frozenset({".py", ".js", ".ts", ".go", ".java", ".rb", ".rs", ".cs", ".php"})


def sensitive_path(parts: tuple[str, ...]) -> bool:
    if not parts:
        return False
    *parents, name = (part.casefold() for part in parts)
    if any(part in PRIVATE_DIRS for part in parents + [name]):
        return True
    if "secrets" in parents + [name] and PurePosixPath(name).suffix not in CODE_SUFFIXES:
        return True
    if name == ".env" or name.startswith(".env."):
        return name.rsplit(".", 1)[-1] not in SAFE_ENV_SUFFIXES
    return name in PRIVATE_NAMES or any(name.endswith(suffix) for suffix in PRIVATE_SUFFIXES)


def known_secret(text: str) -> bool:
    return any(pattern.search(text) for _, pattern in SECRET_RULES)


def literal_secret(line: str) -> bool:
    match = LITERAL.search(line)
    if not match:
        return False
    value = match["value"]
    # shortcut: an unquoted value with no digit is treated as a variable name, so a digit-free .env secret is missed.
    return len(set(value)) >= 8 and not PLACEHOLDER.match(value) and (bool(match["quote"]) or any(c.isdigit() for c in value))


def url_password(line: str) -> bool:
    match = URL_PASSWORD.search(line)
    if not match:
        return False
    value = match["value"]
    # The user:password@ shape is strong evidence, so a digit also counts. Dev defaults like postgres:postgres stay quiet.
    return not PLACEHOLDER.match(value) and (len(set(value)) >= 8 or any(c.isdigit() for c in value))


DEBUG = Rule("CFG001", "medium", "Debug mode enabled in source",
             "Default to debug off and keep development settings isolated from deployed workloads.")
TLS = Rule("CFG002", "high", "TLS certificate verification disabled",
           "Enable certificate verification and configure a trusted CA bundle when required.")
WORKFLOW_PERMS = Rule("CI001", "high", "Workflow token requests write-all",
                      "Grant only the required permission to the specific job that uses it.")
WORKFLOW_PIN = Rule("CI002", "medium", "External workflow action is not pinned",
                    "Pin the action or reusable workflow to a reviewed full commit SHA.")
WORKFLOW_DEFAULT = Rule("CI003", "low", "Workflow has no explicit top-level permissions",
                        "Declare minimal top-level permissions and grant additional permissions per job.")
SENSITIVE_FILE = Rule("SEC006", "medium", "Sensitive file is tracked",
                      "Keep live credentials and private artifacts outside version control. Review history if committed.")
CLAUDE_BYPASS = Rule("CC001", "high", "Claude Code defaults to bypassPermissions",
                     "Use the default permission mode and scope any pre-approved tool grants.")
CLAUDE_ALLOW = Rule("CC002", "high", "Claude Code broadly pre-approves shell or MCP tools",
                    "Replace the broad allow rule with explicit operations that require no user review.")


def constant(node: ast.AST | None, value: bool) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def python_checks(text: str) -> list[Hit]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    hits = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if constant(node.value, True) and any(isinstance(t, ast.Name) and t.id == "DEBUG" for t in targets):
                hits.append(Hit(DEBUG, node.lineno))
            if constant(node.value, False) and any(isinstance(t, ast.Attribute) and t.attr == "verify" for t in targets):
                hits.append(Hit(TLS, node.lineno))
        elif isinstance(node, ast.Call):
            name = getattr(node.func, "attr", getattr(node.func, "id", ""))
            if name == "_create_unverified_context" or any(
                kw.arg == "verify" and constant(kw.value, False) for kw in node.keywords
            ):
                hits.append(Hit(TLS, node.lineno))
            if name == "run" and any(kw.arg == "debug" and constant(kw.value, True) for kw in node.keywords):
                hits.append(Hit(DEBUG, node.lineno))
    return hits


def workflow_checks(lines: list[str]) -> list[Hit]:
    hits = []
    if not any(re.match(r"""^(?:['"]permissions['"]|permissions)\s*:""", line) for line in lines):
        hits.append(Hit(WORKFLOW_DEFAULT, 1))
    for number, line in enumerate(lines, 1):
        if re.match(r"""^\s*(?:['"]permissions['"]|permissions)\s*:\s*['"]?write-all['"]?\s*(?:#.*)?$""", line):
            hits.append(Hit(WORKFLOW_PERMS, number))
        match = re.match(r"""^\s*(?:-\s+)?uses\s*:\s*['"]?([^\s'"#]+)""", line)
        if match:
            action, at, ref = match[1].partition("@")
            if at and not action.startswith(("./", "docker://")) and not re.fullmatch(r"[a-fA-F0-9]{40}", ref):
                hits.append(Hit(WORKFLOW_PIN, number))
    return hits


def claude_settings_checks(text: str):
    try:
        config = json.loads(text)
    except (ValueError, RecursionError):
        return
    permissions = config.get("permissions") if isinstance(config, dict) else None
    if not isinstance(permissions, dict):
        return
    if permissions.get("defaultMode") == "bypassPermissions":
        yield Hit(CLAUDE_BYPASS, 1)
    grants = permissions.get("allow")
    if isinstance(grants, list) and any(
        isinstance(grant, str) and grant.strip() in {"Bash", "Bash(*)", "PowerShell", "PowerShell(*)", "mcp__*"}
        for grant in grants
    ):
        yield Hit(CLAUDE_ALLOW, 1)


def inspect(path: str, text: str):
    location = PurePosixPath(path)
    suffix = location.suffix.casefold()
    lines = text.splitlines()
    for number, line in enumerate(lines, 1):
        specific = [Hit(rule, number) for rule, pattern in SECRET_RULES if pattern.search(line)]
        yield from specific
        if specific:
            continue
        if literal_secret(line):
            yield Hit(LITERAL_RULE, number)
        elif url_password(line):
            yield Hit(URL_RULE, number)
    if suffix == ".py":
        yield from python_checks(text)
    if location.parts[:2] == (".github", "workflows") and suffix in {".yml", ".yaml"}:
        yield from workflow_checks(lines)
    if location.parts[-2:] in {(".claude", "settings.json"), (".claude", "settings.local.json")}:
        yield from claude_settings_checks(text)
