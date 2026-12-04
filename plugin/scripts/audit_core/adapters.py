"""Optional scanner adapters. External result text never reaches a report."""

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from .repository import path_is_reportable
from .rules import Hit, Rule

TOOLS = ("gitleaks", "semgrep", "osv-scanner")
CONTROL_FILES = {".gitleaks.toml", ".gitleaksignore", ".semgrepignore", "osv-scanner.toml"}
LOCKS = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "uv.lock", "poetry.lock",
         "Pipfile.lock", "requirements.txt", "Cargo.lock", "composer.lock", "Gemfile.lock", "pubspec.lock",
         "packages.lock.json", "go.mod"}
MAX_OUTPUT = 16 * 1024 * 1024
RULES = Path(__file__).resolve().parents[2] / "rules"

SEMGREP_RULES = {
    "CORS001": Rule("SG-CORS001", "medium", "Wildcard CORS header in application source",
                    "Allow only necessary origins and verify how credentials are handled."),
    "TLS001": Rule("SG-TLS001", "high", "Node.js TLS verification disabled",
                   "Keep TLS verification enabled and supply the required CA certificates."),
    "PII001": Rule("SG-PII001", "medium", "Request body passed directly to a logger",
                   "Log allowlisted metadata and redact personal data and credentials."),
}


def run_tool(tool: str, args: list[str], area: Path, env: dict[str, str],
             accepted: set[int]) -> object:
    binary = shutil.which(tool, path=env["PATH"])
    if not binary:
        raise ValueError("scanner executable missing")
    with (area / "output.json").open("w+b") as output:
        result = subprocess.run([binary, *args], cwd=area, env=env, stdin=subprocess.DEVNULL,
                                stdout=output, stderr=subprocess.DEVNULL, timeout=120, check=False)
        if result.returncode not in accepted:
            raise ValueError("scanner exited unsuccessfully")
        output.seek(0)
        data = output.read(MAX_OUTPUT + 1)
        if len(data) > MAX_OUTPUT:
            raise ValueError("scanner output too large")
    return json.loads(data)


def location(raw: str, snapshot: Path, files: set[str]) -> str | None:
    path = Path(raw)
    if path.is_absolute():
        path = path.relative_to(snapshot)
    elif path.parts[:1] == (snapshot.name,):
        path = Path(*path.parts[1:])
    name = path.as_posix()
    return name if name in files and path_is_reportable(name) else None


def gitleaks_hits(data: object, snapshot: Path, files: set[str]):
    if data is None:
        return
    for result in data:
        name = location(result["File"], snapshot, files)
        rule_id = result["RuleID"]
        if not name or not re.fullmatch(r"[a-z0-9_-]{1,100}", rule_id, re.ASCII):
            raise ValueError("unexpected Gitleaks match")
        line = result["StartLine"]
        if type(line) is not int or line < 1:
            raise ValueError("invalid Gitleaks line")
        rule = Rule("GL-" + rule_id, "high", "Potential secret detected by Gitleaks",
                    "Verify through the credential owner, rotate if exposed and remove it from the source.")
        yield name, Hit(rule, line, "gitleaks")


def semgrep_hits(data: object, snapshot: Path, files: set[str]):
    if data["errors"]:
        raise ValueError("Semgrep reported analysis errors")
    for result in data["results"]:
        name = location(result["path"], snapshot, files)
        rule = SEMGREP_RULES.get(result["check_id"])
        line = result["start"]["line"]
        if not name or not rule or type(line) is not int or line < 1:
            raise ValueError("unexpected Semgrep match")
        yield name, Hit(rule, line, "semgrep")


def osv_hits(data: object, snapshot: Path, files: set[str]):
    for result in data["results"] or []:
        name = location(result["source"]["path"], snapshot, files)
        if not name:
            raise ValueError("unexpected OSV source")
        for package in result["packages"]:
            for advisory in package.get("vulnerabilities", []):
                advisory_id = advisory["id"]
                if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{2,99}", advisory_id, re.ASCII):
                    raise ValueError("invalid advisory identifier")
                rating = advisory.get("database_specific", {}).get("severity", "")
                severity = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium",
                            "MEDIUM": "medium", "LOW": "low"}.get(rating, "medium")
                rule = Rule("OSV-" + advisory_id, severity, "Dependency advisory " + advisory_id,
                            "Check the affected package and fixed versions in the advisory, then update the lockfile.")
                yield name, Hit(rule, 1, "osv-scanner")


def run(tool: str, area: Path, files: set[str], path_env: str, osv_cache: Path | None, max_file_bytes: int):
    snapshot = area / "source"
    env = {"PATH": path_env, "HOME": str(area), "XDG_CONFIG_HOME": str(area), "XDG_CACHE_HOME": str(area),
           "TMPDIR": str(area), "LC_ALL": "C", "SEMGREP_SEND_METRICS": "off",
           "GOPROXY": "off", "GOSUMDB": "off", "GOTOOLCHAIN": "local", "CARGO_NET_OFFLINE": "true"}
    if tool == "gitleaks":
        args = ["dir", "--config", str(RULES / "gitleaks.toml"), "--redact=100", "--no-banner",
                "--ignore-gitleaks-allow", "--gitleaks-ignore-path", str(area),
                "--report-format=json", "--report-path=-", "--exit-code=9", str(snapshot)]
        data = run_tool(tool, args, area, env, {0, 9})
        return "ok", list(gitleaks_hits(data, snapshot, files))
    if tool == "semgrep":
        args = ["scan", "--config", str(RULES / "semgrep.yml"), "--metrics=off", "--disable-version-check",
                "--disable-nosem", "--no-git-ignore", "--no-rewrite-rule-ids", "--json",
                f"--max-target-bytes={max_file_bytes}",
                "--jobs=2", str(snapshot)]
        data = run_tool(tool, args, area, env, {0})
        return "ok", list(semgrep_hits(data, snapshot, files))
    lockfiles = sorted(name for name in files if Path(name).name in LOCKS)
    if not lockfiles:
        return "no_targets", []
    if not osv_cache or not osv_cache.is_dir():
        raise ValueError("offline OSV database directory missing")
    env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(osv_cache)
    args = ["scan", "source", "--offline", "--no-call-analysis=all", "--format=json"]
    args += ["--lockfile=:" + str(snapshot / name) for name in lockfiles]
    data = run_tool(tool, args, area, env, {0, 1})
    return "ok", list(osv_hits(data, snapshot, files))
