"""Tests for env_guard.audit and the CLI."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from env_guard import audit  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def rules(text):
    return [f["rule"] for f in audit(text)["findings"]]


class TestEnvGuard(unittest.TestCase):
    def test_safe_example_scores_100(self):
        text = (ROOT / "examples" / "safe.env").read_text()
        report = audit(text)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "A")
        self.assertEqual(report["findings"], [])

    def test_risky_example_scores_zero(self):
        text = (ROOT / "examples" / "risky.env").read_text()
        report = audit(text)
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["grade"], "F")

    def test_real_looking_secret_flagged_eg101(self):
        self.assertIn("EG101", rules("API_KEY=Xk9mQ2vLp7Zr4Ns8Wd3Yb6Hc\n"))

    def test_placeholder_secret_not_flagged(self):
        self.assertEqual(rules("API_KEY=your-api-key-here\n"), [])
        self.assertEqual(rules("SESSION_SECRET=<generate-one>\n"), [])

    def test_secret_value_never_printed(self):
        secret = "Xk9mQ2vLp7Zr4Ns8Wd3Yb6Hc1Tf5Gj"
        report = audit(f"API_KEY={secret}\n")
        self.assertNotIn(secret, json.dumps(report))

    def test_private_key_flagged_eg102(self):
        text = "KEY=-----BEGIN RSA PRIVATE KEY-----\n"
        self.assertIn("EG102", rules(text))

    def test_provider_token_shape_flagged_eg103(self):
        token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
        self.assertIn("EG103", rules(f"GITHUB_TOKEN={token}\n"))

    def test_url_password_flagged_eg104(self):
        text = "DATABASE_URL=postgres://admin:S3cret99@db.example.com/app\n"
        self.assertIn("EG104", rules(text))

    def test_url_without_password_not_flagged(self):
        text = "DATABASE_URL=postgres://db.example.com:5432/app\n"
        self.assertNotIn("EG104", rules(text))

    def test_weak_password_flagged_eg105(self):
        self.assertIn("EG105", rules("ADMIN_PASSWORD=password123\n"))

    def test_debug_flagged_eg106(self):
        self.assertIn("EG106", rules("DEBUG=true\n"))
        self.assertNotIn("EG106", rules("DEBUG=false\n"))

    def test_development_env_flagged_eg106(self):
        self.assertIn("EG106", rules("NODE_ENV=development\n"))
        self.assertNotIn("EG106", rules("NODE_ENV=production\n"))

    def test_wildcard_cors_flagged_eg107(self):
        self.assertIn("EG107", rules("CORS_ORIGINS=*\n"))
        self.assertNotIn(
            "EG107", rules("CORS_ORIGINS=https://app.example.com\n"))

    def test_plain_http_flagged_eg108(self):
        self.assertIn("EG108", rules("API_URL=http://api.example.com\n"))
        self.assertNotIn("EG108", rules("API_URL=https://api.example.com\n"))

    def test_http_localhost_not_eg108(self):
        self.assertNotIn("EG108", rules("API_URL=http://localhost:8000\n"))

    def test_tls_verification_off_flagged_eg109(self):
        self.assertIn("EG109", rules("NODE_TLS_REJECT_UNAUTHORIZED=0\n"))
        self.assertNotIn("EG109", rules("NODE_TLS_REJECT_UNAUTHORIZED=1\n"))

    def test_duplicate_key_flagged_eg110(self):
        self.assertIn("EG110", rules("DEBUG=false\nDEBUG=true\n"))

    def test_empty_secret_flagged_eg111(self):
        self.assertIn("EG111", rules("API_SECRET=\n"))
        self.assertNotIn("EG111", rules("APP_NAME=\n"))

    def test_localhost_flagged_eg112(self):
        self.assertIn("EG112", rules("CACHE_URL=redis://127.0.0.1:6379\n"))

    def test_unquoted_spaces_flagged_eg113(self):
        self.assertIn("EG113", rules("GREETING=hello world\n"))
        self.assertNotIn("EG113", rules('GREETING="hello world"\n'))

    def test_jwt_flagged_eg114(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart"
        self.assertIn("EG114", rules(f"SESSION_TOKEN={jwt}\n"))

    def test_comments_and_blank_lines_ignored(self):
        self.assertEqual(rules("# DEBUG=true\n\n# API_KEY=whatever\n"), [])

    def test_export_prefix_parsed(self):
        self.assertIn("EG106", rules("export DEBUG=true\n"))

    def test_score_deducts_by_severity(self):
        # One warning = -10.
        self.assertEqual(audit("DEBUG=true\n")["score"], 90)

    def test_cli_json_and_exit_code(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "env_guard.py"), "--json",
             str(ROOT / "examples" / "risky.env")],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(json.loads(proc.stdout)["score"], 0)

    def test_cli_safe_exit_zero(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "env_guard.py"),
             str(ROOT / "examples" / "safe.env")],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("100/100", proc.stdout)

    def test_cli_missing_file_exit_two(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "env_guard.py"), "no-such.env"],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
