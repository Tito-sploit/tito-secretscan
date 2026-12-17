import json
import os
import tempfile
import unittest

from titosecretscan.engine import (
    Scanner,
    load_baseline,
    looks_like_placeholder,
    mask,
    scan_git_history,
    shannon_entropy,
    sort_findings,
    is_git_repo,
)


def gh_token():
    # Built from parts so this test file never contains a token shaped string.
    return "gh" + "p_" + "aB3xK9mQ2wE7rT1yU5iO8pL4nM6bV0cZ2dF7"


class EntropyTests(unittest.TestCase):
    def test_entropy_of_repeated_character_is_zero(self):
        self.assertEqual(shannon_entropy("aaaaaaaa"), 0.0)

    def test_entropy_of_random_value_is_high(self):
        self.assertGreater(shannon_entropy(gh_token()), 4.5)

    def test_mask_keeps_only_the_edges(self):
        masked = mask(gh_token())
        self.assertTrue(masked.startswith("ghp_"))
        self.assertIn("*", masked)
        self.assertNotIn(gh_token(), masked)

    def test_short_secret_is_still_masked(self):
        self.assertEqual(mask("abc123"), "a*****")


class PlaceholderTests(unittest.TestCase):
    def test_common_placeholders_are_ignored(self):
        for value in ("your_api_key_here", "changeme", "xxxxxxxx", "AKIAIOSFODNN7EXAMPLE"):
            self.assertTrue(looks_like_placeholder(value), value)

    def test_real_looking_value_is_not_a_placeholder(self):
        self.assertFalse(looks_like_placeholder(gh_token()))


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.scanner = Scanner()

    def test_finds_a_github_token(self):
        findings = self.scanner.scan_text(f'token = "{gh_token()}"', "app.py")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "github-pat")
        self.assertEqual(findings[0].path, "app.py")

    def test_secret_is_masked_in_every_field(self):
        findings = self.scanner.scan_text(f'token = "{gh_token()}"', "app.py")
        finding = findings[0]
        self.assertNotIn(gh_token(), finding.secret)
        self.assertNotIn(gh_token(), finding.context)

    def test_allow_comment_suppresses_the_line(self):
        text = f'token = "{gh_token()}"  # tito:allow'
        self.assertEqual(self.scanner.scan_text(text, "app.py"), [])

    def test_placeholder_value_is_not_reported(self):
        text = 'api_key = "your_api_key_here"'
        self.assertEqual(self.scanner.scan_text(text, "settings.py"), [])

    def test_private_key_block_is_critical(self):
        header = "-----BEGIN " + "RSA PRIVATE KEY-----"
        findings = self.scanner.scan_text(header, "id_rsa")
        self.assertEqual(findings[0].severity, "critical")

    def test_duplicate_findings_are_collapsed(self):
        text = f'token = "{gh_token()}"\ntoken = "{gh_token()}"'
        self.assertEqual(self.scanner.scan_paths([]), [])
        self.assertEqual(len(self.scanner.scan_text(text, "a.py")), 1)

    def test_binary_files_are_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "blob.bin")
            with open(path, "wb") as handle:
                handle.write(b"\x00\x01\x02" + gh_token().encode())
            self.assertEqual(self.scanner.scan_paths([tmp]), [])
            self.assertEqual(self.scanner.files_scanned, 0)

    def test_lockfiles_are_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "package-lock.json")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write('{"token": "%s"}' % gh_token())
            self.assertEqual(self.scanner.scan_paths([tmp]), [])

    def test_ignore_file_patterns_are_honoured(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "notes.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(f'token = "{gh_token()}"')
            scanner = Scanner(ignore=["*.txt"])
            self.assertEqual(scanner.scan_paths([tmp]), [])

    def test_entropy_gate_can_be_disabled(self):
        text = 'api_key = "aabbccddeeffaabbccdd"'
        self.assertEqual(self.scanner.scan_text(text, "a.py"), [])
        loose = Scanner(use_entropy=False)
        self.assertTrue(loose.scan_text(text, "a.py"))


class BaselineTests(unittest.TestCase):
    def test_baseline_keys_suppress_findings(self):
        scanner = Scanner()
        finding = scanner.scan_text(f'token = "{gh_token()}"', "a.py")[0]
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump({"findings": [finding.to_dict()]}, handle)
            path = handle.name
        try:
            keys = load_baseline(path)
            self.assertIn(finding.key, keys)
        finally:
            os.unlink(path)


class GitHistoryTests(unittest.TestCase):
    def test_history_scan_finds_a_removed_secret(self):
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            def git(*args):
                subprocess.run(["git", "-C", tmp, *args], check=True,
                               capture_output=True, text=True)

            git("init", "-q")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Test")
            with open(os.path.join(tmp, "config.py"), "w", encoding="utf-8") as handle:
                handle.write(f'token = "{gh_token()}"\n')
            git("add", "config.py")
            git("commit", "-qm", "add config")
            with open(os.path.join(tmp, "config.py"), "w", encoding="utf-8") as handle:
                handle.write("token = os.environ['GITHUB_TOKEN']\n")
            git("commit", "-qam", "remove token")

            self.assertTrue(is_git_repo(tmp))
            findings = scan_git_history(tmp, Scanner())
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].path, "config.py")
            self.assertEqual(len(findings[0].commit), 40)
            # The worktree is clean, which is exactly why history scanning matters.
            self.assertEqual(Scanner().scan_paths([tmp]), [])


if __name__ == "__main__":
    unittest.main()
