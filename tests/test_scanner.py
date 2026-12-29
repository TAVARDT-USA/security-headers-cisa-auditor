import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import scanner


class TestSecurityScanner(unittest.TestCase):
    def test_full_compliant_headers_score_100(self):
        headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            "Server": "cloudflare",
        }
        report = scanner.audit_headers(headers, "https://ag.tavardt.com/")
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "A+")
        self.assertTrue(report["compliant"])

    def test_weak_hsts_and_server_leak_penalized(self):
        headers = {
            "Strict-Transport-Security": "max-age=3600",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
            "Server": "Apache/2.4.54",
            "X-Powered-By": "PHP/8.2.1",
        }
        report = scanner.audit_headers(headers, "https://example.org")
        self.assertEqual(report["score"], 85)
        hsts_check = next(c for c in report["checks"] if c["id"] == "hsts")
        leak_check = next(c for c in report["checks"] if c["id"] == "banner_minimization")
        self.assertFalse(hsts_check["passed"])
        self.assertFalse(leak_check["passed"])

    def test_missing_all_headers_fails_strict(self):
        report = scanner.audit_headers({}, "https://insecure.example")
        self.assertEqual(report["score"], 5)
        self.assertEqual(report["grade"], "F")
        self.assertFalse(report["compliant"])
        md = scanner.format_markdown(report)
        self.assertIn(scanner.STR["fail"], md)

    def test_cli_help_exits_zero(self):
        cli_path = Path(__file__).resolve().parent.parent / "scanner.py"
        res = subprocess.run([sys.executable, str(cli_path), "--help"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)


if __name__ == "__main__":
    unittest.main()
