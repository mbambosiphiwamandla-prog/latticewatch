"""End-to-end CLI run against the bundled example fixture."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class TestCli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "latticewatch", *args],
            cwd=ROOT, capture_output=True, text=True, timeout=60,
        )

    def test_scan_example_fixture_json(self):
        proc = self.run_cli("scan", "examples/vulnerable_app", "--format", "json")
        self.assertEqual(0, proc.returncode, proc.stderr)
        self.assertIn("findings in examples/vulnerable_app", proc.stdout.splitlines()[0])
        report = json.loads(proc.stdout[proc.stdout.index("{"):])
        self.assertGreaterEqual(report["summary"]["total_findings"], 10)
        statuses = report["summary"]["by_quantum_status"]
        self.assertIn("broken", statuses)
        self.assertIn("vulnerable", statuses)

    def test_scan_writes_all_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self.run_cli("scan", "examples/vulnerable_app", "--format", "all", "-o", tmp)
            self.assertEqual(0, proc.returncode, proc.stderr)
            self.assertTrue((Path(tmp) / "report.json").exists())
            self.assertTrue((Path(tmp) / "report.sarif").exists())
            self.assertTrue((Path(tmp) / "report.html").exists())

    def test_missing_rules_dir_fails_cleanly(self):
        proc = self.run_cli("scan", ".", "--rules", "/no/such/dir")
        self.assertEqual(2, proc.returncode)
        self.assertIn("error:", proc.stderr)


if __name__ == "__main__":
    unittest.main()
