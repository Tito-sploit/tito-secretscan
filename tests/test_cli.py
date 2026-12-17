import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(*args):
    return subprocess.run(
        [sys.executable, "-m", "titosecretscan", *args],
        cwd=ROOT, capture_output=True, text=True,
    )


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.secret = "gh" + "p_" + "aB3xK9mQ2wE7rT1yU5iO8pL4nM6bV0cZ2dF7"

    def write(self, name, text):
        path = os.path.join(self.tmp.name, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_clean_directory_exits_zero(self):
        self.write("app.py", "print('hello')\n")
        result = run(self.tmp.name)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("No secrets found", result.stdout)

    def test_finding_exits_one(self):
        self.write("app.py", f'token = "{self.secret}"\n')
        result = run(self.tmp.name)
        self.assertEqual(result.returncode, 1)

    def test_fail_on_never_exits_zero(self):
        self.write("app.py", f'token = "{self.secret}"\n')
        result = run(self.tmp.name, "--fail-on", "never")
        self.assertEqual(result.returncode, 0)

    def test_json_report_parses(self):
        self.write("app.py", f'token = "{self.secret}"\n')
        result = run(self.tmp.name, "--format", "json")
        payload = json.loads(result.stdout)
        self.assertEqual(payload["summary"]["findings"], 1)
        self.assertEqual(payload["findings"][0]["rule_id"], "github-pat")
        self.assertNotIn(self.secret, result.stdout)

    def test_sarif_report_is_well_formed(self):
        self.write("app.py", f'token = "{self.secret}"\n')
        result = run(self.tmp.name, "--format", "sarif")
        payload = json.loads(result.stdout)
        self.assertEqual(payload["version"], "2.1.0")
        run_entry = payload["runs"][0]
        self.assertEqual(run_entry["results"][0]["ruleId"], "github-pat")
        self.assertEqual(run_entry["tool"]["driver"]["name"], "Tito SecretScan")

    def test_output_file(self):
        self.write("app.py", f'token = "{self.secret}"\n')
        target = os.path.join(self.tmp.name, "report.json")
        result = run(self.tmp.name, "--format", "json", "--output", target)
        self.assertEqual(result.returncode, 1)
        with open(target, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["summary"]["findings"], 1)

    def test_severity_filter(self):
        self.write("app.py", f'token = "{self.secret}"\n')
        result = run(self.tmp.name, "--severity", "critical", "--format", "json")
        self.assertEqual(json.loads(result.stdout)["summary"]["findings"], 0)

    def test_missing_path_is_an_error(self):
        result = run(os.path.join(self.tmp.name, "nope"))
        self.assertEqual(result.returncode, 2)

    def test_list_rules(self):
        result = run("--list-rules")
        self.assertEqual(result.returncode, 0)
        self.assertIn("github-pat", result.stdout)


if __name__ == "__main__":
    unittest.main()
