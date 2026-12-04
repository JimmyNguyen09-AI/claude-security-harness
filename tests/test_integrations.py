"""Scanner compatibility tests, enabled when upstream binaries are on PATH."""

import json
import shutil
import unittest
import zipfile

from test_harness import TOKEN, RepoFixture


class ScannerTests(RepoFixture, unittest.TestCase):
    def assert_scan(self, expected, *options):
        result = self.scan("--scope", "full", *options)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn(TOKEN, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["complete"])
        self.assertTrue(expected.issubset({item["id"] for item in report["findings"]}))

    @unittest.skipUnless(shutil.which("gitleaks"), "Gitleaks is not installed")
    def test_gitleaks_redaction(self):
        self.write("config.txt", "token=" + TOKEN)
        self.assert_scan({"GL-github-pat", "SEC002"}, "--gitleaks")
        self.write("config.txt", "token comes from the secret store")
        result = self.scan("--scope", "full", "--gitleaks")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["findings"], [])

    @unittest.skipUnless(shutil.which("semgrep"), "Semgrep is not installed")
    def test_semgrep_local_patterns(self):
        self.write("app.js", 'console.log(req.body);\n'
                   'res.setHeader("Access-Control-Allow-Origin", "*");\n'
                   'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\n'
                   'new https.Agent({keepAlive: true, rejectUnauthorized: false});\n')
        self.assert_scan({"SG-PII001", "SG-TLS001", "SG-CORS001"}, "--semgrep")

    @unittest.skipUnless(shutil.which("osv-scanner"), "OSV-Scanner is not installed")
    def test_osv_local_database(self):
        self.write("requirements.txt", "harness-fixture==1.0.0\n")
        cache = self.area / "offline"
        database = cache / "osv-scalibr/PyPI/all.zip"
        database.parent.mkdir(parents=True)
        advisory = {
            "schema_version": "1.7.0",
            "id": "OSV-TEST-2026-1",
            "modified": "2026-01-01T00:00:00Z",
            "summary": "Synthetic database validator",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "harness-fixture"},
                          "versions": ["1.0.0"]}],
        }
        with zipfile.ZipFile(database, "w") as archive:
            archive.writestr(advisory["id"] + ".json", json.dumps(advisory))
        self.assert_scan({"OSV-OSV-TEST-2026-1"}, "--osv-cache", str(cache))
        database.unlink()
        result = self.scan("--scope", "full", "--osv-cache", str(cache))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
