"""Scanner behaviour on planted fixtures."""

import tempfile
import textwrap
import unittest
from pathlib import Path

from latticewatch.rules import default_rules_dir, load_rules
from latticewatch.scanner import scan_path

RULES = load_rules(default_rules_dir())


class TestScanner(unittest.TestCase):
    def _scan_snippet(self, filename: str, body: str):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / filename
            target.write_text(textwrap.dedent(body))
            return scan_path(tmp, RULES)

    def test_finds_rsa_keygen_in_python(self):
        findings = self._scan_snippet("app.py", """
            from cryptography.hazmat.primitives.asymmetric import rsa
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        """)
        ids = {f.rule_id for f in findings}
        self.assertIn("LW-PY-001", ids)

    def test_finds_md5_in_javascript(self):
        findings = self._scan_snippet("app.js", "const h = crypto.createHash('md5');")
        self.assertIn("LW-JS-003", {f.rule_id for f in findings})

    def test_finds_legacy_tls_in_nginx_conf(self):
        findings = self._scan_snippet("nginx.conf", "ssl_protocols TLSv1 TLSv1.2;")
        self.assertIn("LW-CF-001", {f.rule_id for f in findings})

    def test_skips_comment_lines(self):
        findings = self._scan_snippet("app.py", "# rsa.generate_private_key( is not real here")
        self.assertEqual([], findings)

    def test_clean_code_reports_nothing(self):
        findings = self._scan_snippet("app.py", """
            import hashlib
            digest = hashlib.sha256(b'data').hexdigest()
        """)
        self.assertEqual([], findings)

    def test_line_numbers_are_accurate(self):
        findings = self._scan_snippet("app.py", """
            import hashlib
            x = 1
            h = hashlib.md5(b'x')
        """)
        md5 = next(f for f in findings if f.rule_id == "LW-PY-004")
        self.assertEqual(3, md5.line - 1)  # dedent keeps a leading blank line

    def test_binary_files_are_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "blob.py"
            target.write_bytes(b"\x00\x01rsa.generate_private_key(\x00")
            self.assertEqual([], scan_path(tmp, RULES))


if __name__ == "__main__":
    unittest.main()
