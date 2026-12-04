"""CLI for deterministic, local repository audit."""

import argparse
import json
import shutil
import subprocess
from collections import Counter
from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory

from . import adapters, report
from .repository import (MAX_FILE, MAX_FILES, MAX_TOTAL, AuditError, Repository, excluded_path,
                         path_is_reportable, path_is_safe, trusted_path)
from .rules import LEVELS, SENSITIVE_FILE, Hit, inspect, sensitive_path

VERSION = "0.1.0"
INCOMPLETE = {"file_limit", "byte_limit", "size_limit", "read_error", "unsafe_path", "conflicts", "missing_tracked"}
MAX_FINDINGS = 10000


def audit(args: argparse.Namespace) -> dict:
    repo = Repository(args.repo)
    sources, conflicts = repo.sources(args.scope, args.base, args.path)
    selected = len(sources) + conflicts
    skips: Counter[str] = Counter()
    if conflicts:
        skips["conflicts"] = conflicts
    engines = []
    if args.gitleaks:
        engines.append("gitleaks")
    if args.semgrep:
        engines.append("semgrep")
    if args.osv_cache:
        engines.append("osv-scanner")
    hits = []
    scanned = 0
    total_bytes = 0
    errors = []
    if args.scope == "full" and not selected:
        errors.append("No files selected. Check --path and the repository contents.")
    tool_status = {"builtin": "ok"}
    copied: set[str] = set()
    workspace = TemporaryDirectory(prefix="claude-security-") if engines else nullcontext()
    with workspace as temp:
        area = Path(temp) if temp else None
        snapshot = area / "source" if area else None
        if snapshot:
            snapshot.mkdir(mode=0o700)
        with repo.reader(args.scope, args.max_file_bytes) as read:
            for offset, source in enumerate(sources):
                if offset >= MAX_FILES:
                    skips["file_limit"] += len(sources) - offset
                    break
                if len(hits) >= MAX_FINDINGS:
                    errors.append("Finding limit reached. Narrow the scan with --path.")
                    skips["finding_limit"] += len(sources) - offset
                    break
                name = source.path
                if not path_is_reportable(name):
                    skips["unsafe_path"] += 1
                    continue
                if excluded_path(name):
                    skips["excluded"] += 1
                    continue
                if source.tracked and sensitive_path(tuple(name.split("/"))):
                    hits.append((name, Hit(SENSITIVE_FILE, 1)))
                if source.mode in {"120000", "160000"}:
                    skips["non_regular"] += 1
                    continue
                data, reason = read(source)
                if data is None:
                    if reason == "missing" and args.scope == "diff" and not source.tracked:
                        continue
                    if reason == "missing" and source.tracked and args.scope == "full":
                        skips["deleted"] += 1
                    else:
                        skips["missing_tracked" if reason == "missing" and source.tracked else reason] += 1
                    continue
                total_bytes += len(data)
                if total_bytes > MAX_TOTAL:
                    skips["byte_limit"] += len(sources) - offset
                    break
                if b"\0" in data:
                    skips["binary"] += 1
                    continue
                try:
                    text = data.decode("utf-8-sig")
                except UnicodeDecodeError:
                    skips["non_utf8"] += 1
                    continue
                for hit in inspect(name, text):
                    if len(hits) >= MAX_FINDINGS:
                        errors.append("Finding limit reached. Narrow the scan with --path.")
                        break
                    hits.append((name, hit))
                if errors:
                    skips["finding_limit"] += len(sources) - offset
                    break
                scanned += 1
                if snapshot and Path(name).name not in adapters.CONTROL_FILES:
                    target = snapshot / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
                    copied.add(name)
        for tool in engines:
            if not copied:
                tool_status[tool] = "no_targets"
                continue
            try:
                status, external = adapters.run(tool, area, copied, repo.env["PATH"], args.osv_cache, args.max_file_bytes)
            except (ValueError, TypeError, AttributeError, KeyError, OSError, subprocess.TimeoutExpired, OverflowError):
                tool_status[tool] = "error"
                errors.append(f"{tool} failed. Check the executable, version and local scanner configuration.")
            else:
                tool_status[tool] = status
                if len(hits) + len(external) > MAX_FINDINGS:
                    tool_status[tool] = "truncated"
                    errors.append(f"{tool} finding limit reached. Narrow the scan with --path.")
                hits.extend(external[:MAX_FINDINGS - len(hits)])
    if INCOMPLETE.intersection(skips):
        errors.append("One or more selected files could not be inspected. See coverage counts.")
    return {"schema_version": 1, "scope": args.scope, "complete": not errors,
            "coverage": {"selected": selected, "scanned": scanned, "skipped": dict(sorted(skips.items()))},
            "scanners": tool_status, "errors": errors, "findings": report.findings(hits)}


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="claude-security-harness", description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="inspect repository source without running it")
    scan.add_argument("--repo", type=Path, default=Path.cwd())
    scan.add_argument("--scope", choices=("diff", "full", "staged"), default="diff")
    scan.add_argument("--base", help="compare against the merge base of HEAD and this local Git ref (diff only)")
    scan.add_argument("--path", action="append", type=repo_path, default=[], metavar="RELATIVE_PATH",
                      help="limit to this repository-relative file or directory, repeatable")
    scan.add_argument("--max-file-bytes", type=file_limit, default=MAX_FILE, metavar="BYTES",
                      help=f"per-file size limit (default {MAX_FILE})")
    scan.add_argument("--format", choices=("markdown", "json", "sarif"), default="markdown")
    scan.add_argument("--fail-on", choices=("none", *LEVELS), default="none")
    scan.add_argument("--gitleaks", action="store_true", help="also run installed Gitleaks v8")
    scan.add_argument("--semgrep", action="store_true", help="also run installed Semgrep CE")
    scan.add_argument("--osv-cache", type=Path, help="also run installed OSV-Scanner v2 against a local database")
    commands.add_parser("doctor", help="check availability of required and optional executables")
    return parser


def repo_path(value: str) -> str:
    value = value.rstrip("/")
    if value != "." and not path_is_safe(value):
        raise argparse.ArgumentTypeError("use a literal path relative to the repository root")
    return value


def file_limit(value: str) -> int:
    size = int(value)
    if not 0 < size <= MAX_TOTAL:
        raise argparse.ArgumentTypeError(f"use an integer from 1 to {MAX_TOTAL}")
    return size


def main() -> int:
    parser = make_parser()
    args = parser.parse_args()
    if args.command == "doctor":
        search = trusted_path(Path.cwd().resolve())
        tools = ("git", "claude", *adapters.TOOLS)
        available = {tool: shutil.which(tool, path=search) is not None for tool in tools}
        print(json.dumps(available, indent=2))
        return 0 if available["git"] else 2
    if args.base and args.scope != "diff":
        parser.error("--base is only valid with --scope diff")
    try:
        if args.osv_cache:
            args.osv_cache = args.osv_cache.resolve()
        result = audit(args)
    except (AuditError, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, AuditError) else "Repository input could not be inspected."
        result = {"schema_version": 1, "scope": args.scope, "complete": False,
                  "coverage": {"selected": 0, "scanned": 0, "skipped": {}}, "scanners": {},
                  "errors": [reason], "findings": []}
    if args.format == "markdown":
        print(report.markdown(result))
    else:
        output = report.sarif(result) if args.format == "sarif" else result
        print(json.dumps(output, indent=2, ensure_ascii=True))
    if not result["complete"]:
        return 2
    if args.fail_on != "none" and any(
        LEVELS.index(item["severity"]) >= LEVELS.index(args.fail_on) for item in result["findings"]
    ):
        return 1
    return 0
