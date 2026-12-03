"""Priority scoring: ordering and explainability."""

import unittest

from latticewatch.models import Finding
from latticewatch.scoring import band, score_finding, score_all


def make(**overrides):
    base = dict(rule_id="LW-XX-001", name="x", file_path="a.py", line=1, column=1,
                matched_text="x", algorithm="RSA", category="asymmetric-encryption",
                quantum_status="vulnerable", severity="high", cwe=["CWE-326"],
                message="m", pqc_replacement="ML-KEM (FIPS 203)", hndl_exposure=False)
    base.update(overrides)
    return Finding(**base)


class TestScoring(unittest.TestCase):
    def test_broken_outranks_vulnerable(self):
        broken = score_finding(make(quantum_status="broken", severity="critical"))
        vulnerable = score_finding(make())
        self.assertGreater(broken.priority, vulnerable.priority)

    def test_hndl_raises_confidentiality_findings(self):
        with_hndl = score_finding(make(hndl_exposure=True))
        without = score_finding(make(hndl_exposure=False))
        self.assertGreater(with_hndl.priority, without.priority)

    def test_rationale_is_attached(self):
        f = score_finding(make(hndl_exposure=True))
        self.assertTrue(any("harvest-now-decrypt-later" in r for r in f.rationale))

    def test_sorting_puts_highest_priority_first(self):
        low = make(quantum_status="weakened", severity="low")
        high = make(quantum_status="broken", severity="critical", line=2)
        ordered = score_all([low, high])
        self.assertEqual("broken", ordered[0].quantum_status)

    def test_bands(self):
        self.assertEqual("migrate-first", band(85))
        self.assertEqual("high", band(60))
        self.assertEqual("medium", band(45))
        self.assertEqual("monitor", band(10))


if __name__ == "__main__":
    unittest.main()
