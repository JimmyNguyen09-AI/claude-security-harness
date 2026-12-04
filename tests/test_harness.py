import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import evaluate

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugin"
SCRIPTS = PLUGIN / "scripts"
TOKEN = "gh" + "p_" + "A9bCdEf012" * 4


class RepoFixture:
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="harness test ")
        self.addCleanup(temp.cleanup)
        self.area = Path(temp.name).resolve()
        self.repo = self.area / "application"
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Harness Fixture")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "core.hooksPath", os.devnull)
        self.write("README.md", "# Demo\n")
        self.git("add", ".")
        self.git("commit", "-qm", "Initial commit")

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.repo, capture_output=True, text=True, check=True).stdout.strip()

    def write(self, name, contents):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents, encoding="utf-8")
        return path

    def scan(self, *args, env=None, output="json"):
        return subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "audit.py"), "scan",
                               "--repo", str(self.repo), "--format", output, *args],
                              cwd=self.repo, env=env, capture_output=True, text=True, timeout=30)


class TemporaryRepo(RepoFixture, unittest.TestCase):
    def test_new_and_changed_sources_with_redaction(self):
        self.write(".gitignore", "ignored.env\n")
        self.write("ignored.env", TOKEN)
        self.write("src/config.py", f'TOKEN = "{TOKEN}"\nDEBUG = True\n')
        self.write(".github/workflows/build.yml", "permissions: write-all\n    - uses: actions/example@v3\n")
        result = self.scan("--fail-on", "high")
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["complete"])
        self.assertEqual({hit["id"] for hit in report["findings"]}, {"SEC002", "CFG001", "CI001", "CI002"})
        self.assertNotIn(TOKEN, result.stdout + result.stderr)
        self.assertNotIn("ignored.env", result.stdout)

    def test_staged_uses_index_even_after_worktree_fix(self):
        self.write("config.txt", TOKEN)
        self.git("add", "config.txt")
        self.write("config.txt", "uses a secret store")
        staged = self.scan("--scope", "staged", "--fail-on", "high")
        self.assertEqual(staged.returncode, 1, staged.stderr)
        self.assertEqual(json.loads(staged.stdout)["findings"][0]["id"], "SEC002")
        diff = self.scan("--scope", "diff")
        self.assertEqual(json.loads(diff.stdout)["findings"], [])

    def test_diff_merge_base_and_deleted_file(self):
        self.write("removed.txt", "old")
        self.git("add", ".")
        self.git("commit", "-qm", "Create file on main")
        self.git("switch", "-qc", "topic")
        self.git("rm", "-q", "removed.txt")
        self.write("committed.txt", TOKEN)
        self.git("add", ".")
        self.git("commit", "-qm", "Topic changes")
        self.assertEqual(json.loads(self.scan().stdout)["findings"], [])
        report = json.loads(self.scan("--base", "main").stdout)
        self.assertEqual(report["coverage"]["selected"], 1)
        self.assertEqual(report["findings"][0]["path"], "committed.txt")

    def test_staged_initial_commit(self):
        self.git("switch", "-q", "--orphan", "initial")
        self.write("file.txt", TOKEN)
        self.git("add", ".")
        result = self.scan("--scope", "staged", "--fail-on", "high")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)

    def test_full_skips_symlinks_and_special_files(self):
        outside = self.area / "outside"
        outside.mkdir()
        (outside / "key.txt").write_text(TOKEN)
        self.write("sub/key.txt", "safe")
        self.git("add", "sub/key.txt")
        (self.repo / "sub/key.txt").unlink()
        (self.repo / "sub").rmdir()
        (self.repo / "sub").symlink_to(outside, target_is_directory=True)
        (self.repo / "key.txt").symlink_to(outside / "key.txt")
        os.mkfifo(self.repo / "queue")
        report = json.loads(self.scan("--scope", "full").stdout)
        self.assertTrue(report["complete"])
        self.assertGreaterEqual(report["coverage"]["skipped"]["non_regular"], 2)
        self.assertEqual(report["findings"], [])

    def test_tracked_binary_key_filename_has_metadata_finding(self):
        path = self.write("config/client.p12", "")
        path.write_bytes(b"\x00\xff")
        self.git("add", "config/client.p12")
        report = json.loads(self.scan("--scope", "staged").stdout)
        self.assertEqual(report["findings"][0]["id"], "SEC006")
        self.assertEqual(report["coverage"]["skipped"]["binary"], 1)

    def test_bounded_read_and_invalid_base_report_incomplete(self):
        self.write("oversize.txt", "z" * (2 * 1024 * 1024 + 1))
        result = self.scan("--scope", "full")
        self.assertEqual(result.returncode, 2)
        report = json.loads(result.stdout)
        self.assertFalse(report["complete"])
        self.assertEqual(report["coverage"]["skipped"], {"size_limit": 1})
        upgraded = self.scan("--scope", "full", "--max-file-bytes", "2097153")
        self.assertEqual(upgraded.returncode, 0, upgraded.stdout + upgraded.stderr)
        result = self.scan("--base", "--version^{commit}")
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("Traceback", result.stderr)

    def test_paths_are_literal_and_filter_index_and_worktree(self):
        self.write("packages/owned/a.txt", TOKEN)
        self.write("packages/other/b.txt", TOKEN)
        self.write("packages/owned/[code].txt", TOKEN)
        self.git("add", ".")
        for mode in ("full", "diff", "staged"):
            result = self.scan("--scope", mode, "--path", "packages/owned/[code].txt")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["coverage"]["selected"], 1)
            self.assertEqual(report["findings"][0]["path"], "packages/owned/[code].txt")

    def test_full_scan_that_selects_no_file_is_incomplete(self):
        result = self.scan("--scope", "full", "--path", "no/such/dir")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertFalse(json.loads(result.stdout)["complete"])

    def test_claude_settings_flag_overbroad_permissions(self):
        path = ".claude/settings.json"
        permissions = {"defaultMode": "bypassPermissions", "allow": ["Bash(*)", "mcp__*"]}
        self.write(path, json.dumps({"permissions": permissions}))
        result = self.scan("--fail-on", "high")
        self.assertEqual(result.returncode, 1)
        self.assertEqual({item["id"] for item in json.loads(result.stdout)["findings"]}, {"CC001", "CC002"})
        self.write(path, json.dumps({"permissions": {"defaultMode": "default", "allow": ["Bash(git status)"]}}))
        self.assertEqual(json.loads(self.scan().stdout)["findings"], [])

    def test_sensitive_filename_and_markdown_are_safe(self):
        self.write(TOKEN + ".txt", "safe")
        self.write("<script>|file.txt", TOKEN)
        report = self.scan("--scope", "full", output="markdown")
        self.assertEqual(report.returncode, 2)
        self.assertNotIn(TOKEN, report.stdout + report.stderr)
        self.assertNotIn("<script>", report.stdout)
        self.assertIn("&lt;script&gt;&#124;file.txt", report.stdout)

    def test_sarif_relative_uri_and_stable_fingerprint(self):
        name = "app/source ##.txt"
        self.write(name, TOKEN)
        first = json.loads(self.scan(output="sarif").stdout)["runs"][0]["results"][0]
        self.write(name, "unrelated line\n" + TOKEN)
        after = json.loads(self.scan(output="sarif").stdout)["runs"][0]["results"][0]
        self.assertEqual(first["partialFingerprints"], after["partialFingerprints"])
        physical = after["locations"][0]["physicalLocation"]
        self.assertEqual(physical["artifactLocation"]["uri"], "app/source%20%23%23.txt")
        self.assertEqual(physical["region"]["startLine"], 2)

    def test_optional_scanners_drop_raw_output(self):
        fixture = self.area / "bin"
        fixture.mkdir()
        cases = {
            "gitleaks": ([{"File": "source/config.js", "RuleID": "generic-api-key",
                           "StartLine": 2, "Secret": TOKEN}], ["--redact=100", "--ignore-gitleaks-allow"]),
            "semgrep": ({"errors": [], "results": [{"path": "source/config.js", "check_id": "PII001",
                                                  "start": {"line": 3}, "extra": {"message": TOKEN}}]},
                        ["--metrics=off", "--disable-version-check"]),
            "osv-scanner": ({"results": [{"source": {"path": "source/package-lock.json"},
                                         "packages": [{"package": {"name": TOKEN},
                                                       "vulnerabilities": [{"id": "CVE-2099-10001",
                                                                            "details": TOKEN}]}]}]},
                            ["--offline", "--no-call-analysis=all"]),
        }
        for name, (data, flags) in cases.items():
            script = fixture / name
            script.write_text(f"#!{sys.executable}\nimport os, sys\n"
                              f"assert all(flag in sys.argv for flag in {flags!r})\n"
                              "assert 'HARNESS_TEST_CREDENTIAL' not in os.environ\n"
                              f"print({json.dumps(data)!r})\n")
            script.chmod(0o700)
        self.write("config.js", "// source")
        self.write("package-lock.json", "{}")
        cache = self.area / "cache"
        cache.mkdir()
        env = dict(os.environ, PATH=f"{fixture}{os.pathsep}{os.environ['PATH']}", HARNESS_TEST_CREDENTIAL=TOKEN)
        result = self.scan("--gitleaks", "--semgrep", "--osv-cache", str(cache), env=env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn(TOKEN, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["scanners"], dict.fromkeys(["builtin", *cases], "ok"))
        self.assertEqual({item["id"] for item in report["findings"]},
                         {"GL-generic-api-key", "SG-PII001", "OSV-CVE-2099-10001"})

    def test_optional_scan_errors_fail_closed(self):
        fixture = self.area / "bin"
        fixture.mkdir()
        # An explicitly installed scanner returning unusable data must not look like a clean scan.
        broken = fixture / "gitleaks"
        broken.write_text("#!/bin/sh\nexit 63\n")
        broken.chmod(0o700)
        env = dict(os.environ, PATH=f"{fixture}{os.pathsep}{os.environ['PATH']}")
        result = self.scan("--scope", "full", "--gitleaks", env=env)
        self.assertEqual(result.returncode, 2)
        report = json.loads(result.stdout)
        self.assertFalse(report["complete"])
        self.assertEqual(report["scanners"]["gitleaks"], "error")

    def hook(self, event_name, **fields):
        result = subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "guard.py"), event_name],
                                input=json.dumps(dict(fields, hook_event_name=event_name, cwd=str(self.repo))),
                                text=True, capture_output=True, cwd=self.repo, check=True)
        self.assertNotIn(TOKEN, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        return json.loads(result.stdout) if result.stdout else {}

    def test_guard_denies_prompt_writes_and_sensitive_reads(self):
        prompt = self.hook("UserPromptSubmit", prompt="Configure with " + TOKEN)
        self.assertEqual(prompt["decision"], "block")
        self.assertEqual(self.hook("UserPromptSubmit", prompt="Review authorization"), {})
        calls = {"Write": {"file_path": "src/config.ts", "content": TOKEN},
                 "Edit": {"file_path": "src/config.ts", "new_string": TOKEN},
                 "NotebookEdit": {"notebook_path": "docs/example.ipynb", "new_source": TOKEN},
                 "MultiEdit": {"file_path": "src/config.ts", "edits": [{"new_string": TOKEN}]},
                 "Read": {"file_path": "src/.env.local"},
                 "Grep": {"path": "secrets"},
                 "Glob": {"path": ".ssh"}}
        for tool, data in calls.items():
            with self.subTest(tool=tool):
                result = self.hook("PreToolUse", tool_name=tool, tool_input=data)
                self.assertEqual(result["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_guard_checks_symlink_and_local_source(self):
        private = self.write(".env", "depends on a secret store")
        (self.repo / "config.txt").symlink_to(private)
        self.write("src/app.js", TOKEN)
        for name in ("config.txt", "src/app.js"):
            result = self.hook("PreToolUse", tool_name="Read", tool_input={"file_path": name})
            self.assertEqual(result["hookSpecificOutput"]["permissionDecision"], "deny")
        self.write(".env.example", "API_KEY=replace_me")
        self.assertEqual(self.hook("PreToolUse", tool_name="Read", tool_input={"file_path": ".env.example"}), {})
        self.assertEqual(self.hook("PreToolUse", tool_name="Edit",
                                   tool_input={"file_path": "src/app.js", "old_string": TOKEN,
                                               "new_string": "loadSecret()"}), {})


class EvaluationTests(unittest.TestCase):
    def test_corpus_has_no_regressions(self):
        # Seeded problems, clean files and hook probes live in tests/evaluate.py; run it for the table.
        self.assertEqual(evaluate.failures(evaluate.measure()), [])


class PackagingTests(unittest.TestCase):
    def test_marketplace_and_hook_paths_are_packaged(self):
        market = json.loads((ROOT / ".claude-plugin/marketplace.json").read_text())
        entry = market["plugins"][0]
        plugin = ROOT / entry["source"]
        manifest = json.loads((plugin / ".claude-plugin/plugin.json").read_text())
        self.assertEqual(entry["name"], manifest["name"])
        hooks = json.loads((plugin / "hooks/hooks.json").read_text())["hooks"]
        for event, groups in hooks.items():
            for group in groups:
                for hook in group["hooks"]:
                    target = hook["args"][2].removeprefix("${CLAUDE_PLUGIN_ROOT}/")
                    self.assertTrue((plugin / target).is_file())
                    self.assertEqual(event, hook["args"][3])
                    self.assertEqual(hook["onFailure"], "block")
        skills = list(plugin.glob("skills/*/SKILL.md"))
        self.assertEqual({skill.parent.name for skill in skills}, {"audit", "triage", "incident"})
        self.assertTrue(all("disable-model-invocation: true" in skill.read_text() for skill in skills))
