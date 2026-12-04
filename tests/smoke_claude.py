"""Exercise Claude Code's real prompt hook without a model account."""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from test_harness import TOKEN

plugin = Path(__file__).resolve().parents[1] / "plugin"
claude = shutil.which("claude")
if not claude:
    raise SystemExit("Claude Code is required for this smoke test.")

with tempfile.TemporaryDirectory(prefix="harness-claude-") as folder:
    area = Path(folder)
    project = area / "project"
    project.mkdir()
    config = area / "config"
    config.mkdir()
    env = {
        "PATH": os.environ["PATH"],
        "CLAUDE_CONFIG_DIR": str(config),
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "ANTHROPIC_BASE_URL": "http://127.0.0.1:9",
    }
    start = [claude, "--restricted", "--tools", "Read,Glob", "--disallowedTools", "mcp__*",
             "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}', "--plugin-dir", str(plugin), "-p"]
    result = subprocess.run([*start, "Review " + TOKEN], cwd=project, env=env,
                            capture_output=True, text=True, timeout=20)
    if "Security Harness detected a recognized credential format" not in result.stdout + result.stderr:
        raise SystemExit("Claude Code did not deliver the synthetic credential to the prompt guard.")

    result = subprocess.run([*start, "Review authorization"], cwd=project, env=env,
                            capture_output=True, text=True, timeout=20)
    if "blocked by hook" in result.stdout + result.stderr:
        raise SystemExit("Claude Code blocked a clean prompt.")

print("Claude Code ran the prompt guard with a synthetic credential and a clean prompt.")
