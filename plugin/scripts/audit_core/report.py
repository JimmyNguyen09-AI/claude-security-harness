"""Versioned and redacted report formats."""

import hashlib
import html
from collections import Counter
from dataclasses import asdict
from urllib.parse import quote

from .rules import LEVELS, Hit

MARKDOWN_PATH = str.maketrans({character: f"&#{ord(character)};" for character in "|`[]()!*_~"})


def findings(hits: list[tuple[str, Hit]]) -> list[dict]:
    seen: set[tuple[str, str, str, int]] = set()
    occurrences: Counter[tuple[str, str, str]] = Counter()
    results = []
    for path, hit in sorted(hits, key=lambda item: (item[0], item[1].line, item[1].source, item[1].rule.id)):
        key = (path, hit.source, hit.rule.id)
        location = (*key, hit.line)
        if location in seen:
            continue
        seen.add(location)
        occurrences[key] += 1
        stamp = "\0".join((*key, str(occurrences[key]))).encode("utf-8")
        results.append({**asdict(hit.rule), "source": hit.source, "path": path, "line": hit.line,
                        "fingerprint": hashlib.sha256(stamp).hexdigest()})
    return sorted(results, key=lambda item: (-LEVELS.index(item["severity"]), item["path"], item["line"], item["id"]))


def markdown(report: dict) -> str:
    coverage = report["coverage"]
    state = "complete" if report["complete"] else "incomplete"
    lines = ["# Security audit", "",
             f"{report['scope']} scope · {coverage['scanned']} of {coverage['selected']} files inspected · {state}", ""]
    if report["scanners"]:
        lines.append("Scanners · " + ", ".join(f"{tool}={status}" for tool, status in report["scanners"].items()))
    if coverage["skipped"]:
        lines.append("Skipped · " + ", ".join(f"{key}={count}" for key, count in coverage["skipped"].items()))
    for reason in report["errors"]:
        lines.append(f"- {reason}")
    if report["findings"]:
        lines.extend(["", "| Severity | Rule | Location | Finding |", "| --- | --- | --- | --- |"])
        for item in report["findings"]:
            path = html.escape(item["path"], quote=True).translate(MARKDOWN_PATH)
            lines.append(f"| {item['severity']} | {item['id']} | <code>{path}:{item['line']}</code> | {item['title']} |")
        lines.extend(["", "## Remediation", ""])
        by_rule = {item["id"]: item["remediation"] for item in report["findings"]}
        lines.extend(f"- **{rule}** — {remediation}" for rule, remediation in sorted(by_rule.items()))
    else:
        lines.extend(["", "No findings in the inspected material."])
    return "\n".join(lines)


def sarif(report: dict) -> dict:
    rules = {item["id"]: {"id": item["id"], "shortDescription": {"text": item["title"]},
                          "help": {"text": item["remediation"]}} for item in report["findings"]}
    results = []
    for item in report["findings"]:
        level = "note"
        if item["severity"] in {"high", "critical"}:
            level = "error"
        elif item["severity"] == "medium":
            level = "warning"
        physical = {"artifactLocation": {"uri": quote(item["path"], safe="/")},
                    "region": {"startLine": item["line"]}}
        results.append({"ruleId": item["id"], "level": level, "message": {"text": item["title"]},
                        "locations": [{"physicalLocation": physical}],
                        "partialFingerprints": {"harnessLocation/v1": item["fingerprint"]},
                        "properties": {"severity": item["severity"], "source": item["source"]}})
    invocation = {"executionSuccessful": report["complete"],
                  "toolExecutionNotifications": [{"level": "error", "message": {"text": reason}}
                                                 for reason in report["errors"]]}
    return {"version": "2.1.0", "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
            "runs": [{"tool": {"driver": {"name": "Claude Security Harness", "rules": list(rules.values())}},
                      "invocations": [invocation], "results": results,
                      "properties": {"scope": report["scope"], "coverage": report["coverage"],
                                     "scanners": report["scanners"]}}]}
