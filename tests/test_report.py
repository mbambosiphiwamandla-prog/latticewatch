"""Report builders produce valid, complete structures."""

import json
import unittest

from latticewatch.models import Finding
from latticewatch.report.html import render_html
from latticewatch.report.json_report import build_report
from latticewatch.report.sarif import build_sarif
from latticewatch.scoring import score_all


def sample_findings():
    return score_all([
        Finding(rule_id="LW-PY-001", name="RSA key generation (cryptography library)",
                file_path="app.py", line=3, column=12, matched_text="rsa.generate_private_key(",
                algorithm="RSA", category="asymmetric-encryption", quantum_status="vulnerable",
                severity="high", cwe=["CWE-326"], message="RSA falls to Shor's algorithm.",
                pqc_replacement="ML-KEM (FIPS 203)", hndl_exposure=True),
    ])


class TestReports(unittest.TestCase):
    def test_json_report_shape(self):
        report = build_report(sample_findings(), "demo")
        self.assertEqual(1, report["summary"]["total_findings"])
        self.assertIn("migration_advisory", report)
        self.assertEqual("LW-PY-001", report["findings"][0]["rule_id"])
        self.assertTrue(report["references"])

    def test_sarif_is_valid_envelope(self):
        sarif = build_sarif(sample_findings(), "demo")
        self.assertEqual("2.1.0", sarif["version"])
        run = sarif["runs"][0]
        self.assertEqual("LatticeWatch", run["tool"]["driver"]["name"])
        self.assertEqual(1, len(run["results"]))
        self.assertEqual("app.py", run["results"][0]["locations"][0]
                         ["physicalLocation"]["artifactLocation"]["uri"])
        json.dumps(sarif)  # must be serializable

    def test_html_escapes_content(self):
        html = render_html(sample_findings(), "demo")
        self.assertIn("LatticeWatch", html)
        self.assertIn("app.py", html)
        self.assertNotIn("<script", html)

    def test_empty_scan_still_reports(self):
        report = build_report([], "demo")
        self.assertEqual(0, report["summary"]["total_findings"])
        self.assertIn("LatticeWatch", render_html([], "demo"))


if __name__ == "__main__":
    unittest.main()
