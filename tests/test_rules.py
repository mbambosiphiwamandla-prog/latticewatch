"""All bundled rules must parse, validate, and carry sane metadata."""

import unittest

from latticewatch.rules import default_rules_dir, load_rules


class TestRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = load_rules(default_rules_dir())

    def test_rules_load(self):
        self.assertGreaterEqual(len(self.rules), 25)

    def test_ids_are_namespaced(self):
        for rule in self.rules:
            self.assertRegex(rule.id, r"^LW-[A-Z]{1,2}-\d{3}$", rule.id)

    def test_pqc_replacement_mentions_a_standard(self):
        for rule in self.rules:
            self.assertTrue(
                any(token in rule.pqc_replacement for token in
                    ("FIPS", "SHA-2", "AES-256", "ChaCha20", "ML-KEM", "ML-DSA", "SLH-DSA", "TLS 1.3", "sntrup")),
                f"{rule.id} replacement lacks a concrete target: {rule.pqc_replacement}",
            )


if __name__ == "__main__":
    unittest.main()
