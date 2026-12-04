#!/usr/bin/env python3
"""Claude Code hook. Decisions are fixed strings without payload fragments."""

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from audit_core.repository import read_worktree
from audit_core.rules import known_secret, sensitive_path

MAX_EVENT = 4 * 1024 * 1024
MAX_READ = 16 * 1024 * 1024  # a larger file cannot be inspected inside the hook timeout, so it is denied
PATH_KEYS = {"file_path", "notebook_path", "path", "path_to_read", "path_to_write"}
WRITES = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
TOOLS = WRITES | {"Read", "Grep", "Glob"}
BAD_EVENT = "Security Harness could not inspect this request."
PRIVATE = "Security Harness blocked a sensitive file path. Use redacted inputs."
SECRET = "Security Harness detected a recognized credential format. Remove it from the request or source."


def protected(path: Path, base: Path) -> tuple[bool, Path]:
    target = path if path.is_absolute() else base / path
    resolved = target.resolve()
    return sensitive_path(target.parts) or sensitive_path(resolved.parts), resolved


def pre_tool(event: dict) -> str | None:
    tool = event.get("tool_name")
    if tool not in TOOLS:
        return None
    inputs = event.get("tool_input")
    cwd = event.get("cwd")
    if not isinstance(inputs, dict) or not isinstance(cwd, str) or not Path(cwd).is_absolute():
        return BAD_EVENT
    base = Path(cwd)
    root = Path(os.environ.get("CLAUDE_PROJECT_DIR") or cwd).resolve()
    for key in PATH_KEYS & inputs.keys():
        value = inputs[key]
        if value is None and tool in {"Grep", "Glob"}:
            continue
        if not isinstance(value, str) or not value or "\x00" in value:
            return BAD_EVENT
        if known_secret(value):
            return SECRET
        is_private, resolved = protected(Path(value).expanduser(), base)
        if is_private:
            return PRIVATE
        if tool == "Read" and resolved.is_relative_to(root):
            root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                data, why = read_worktree(root_fd, resolved.relative_to(root).as_posix(), MAX_READ)
            finally:
                os.close(root_fd)
            if why == "size_limit":
                return BAD_EVENT
            if data and known_secret(data.decode("utf-8", errors="replace")):
                return SECRET
    if tool in WRITES and any(known_secret(item) for item in proposed_text(inputs)):
        return SECRET
    return None


def proposed_text(inputs: dict):
    for key in ("content", "new_string", "new_source"):
        value = inputs.get(key)
        if isinstance(value, str):
            yield value
    edits = inputs.get("edits")
    if isinstance(edits, list):
        for edit in edits:
            if isinstance(edit, dict) and isinstance(edit.get("new_string"), str):
                yield edit["new_string"]


def decision(event_name: str, reason: str) -> dict:
    if event_name == "UserPromptSubmit":
        return {"decision": "block", "reason": reason}
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": reason}}


def main() -> int:
    event_name = sys.argv[1]
    try:
        raw = sys.stdin.buffer.read(MAX_EVENT + 1)
        if len(raw) > MAX_EVENT:
            raise ValueError
        event = json.loads(raw)
        if event["hook_event_name"] != event_name:
            raise ValueError
        if event_name == "PreToolUse":
            reason = pre_tool(event)
        else:
            prompt = event["prompt"]
            if not isinstance(prompt, str):
                raise ValueError
            reason = SECRET if known_secret(prompt) else None
    except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError):
        reason = BAD_EVENT
    if reason:
        print(json.dumps(decision(event_name, reason)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
