"""Regression tests for de-duplicating only identical SARIF nodes."""
import unittest
from scripts.normalize_govulncheck_sarif import normalize_sarif


class SarifNormalizationTests(unittest.TestCase):
    def test_dedupes_tags_and_identical_stacks_preserving_findings(self):
        first = {"message": {"text": "A"}}
        second = {"message": {"text": "B"}}
        payload = {
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"rules": [
                    {"properties": {"tags": ["network", "network", "security"]}},
                ]}},
                "results": [
                    {"ruleId": "GO-2026-1", "stacks": [first, first.copy(), second]},
                    {"ruleId": "GO-2026-2", "stacks": [second]},
                ],
            }],
        }
        self.assertEqual(normalize_sarif(payload), 2)
        self.assertEqual(payload["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"],
                         ["network", "security"])
        self.assertEqual(len(payload["runs"][0]["results"]), 2)
        self.assertEqual(payload["runs"][0]["results"][0]["stacks"], [first, second])
        self.assertEqual(normalize_sarif(payload), 0)

    def test_invalid_version_refuses_rewrite(self):
        with self.assertRaises(ValueError):
            normalize_sarif({"version": "2.0.0", "runs": []})


if __name__ == "__main__":
    unittest.main()
