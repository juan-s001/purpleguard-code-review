"""Tests for tiered LOW/INFO static hygiene rules in Python SAST."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from purpleguard.engines.registry import run_scan
from purpleguard.gate import GatePolicy, evaluate_gate
from purpleguard.models import Severity


class TestStaticHygieneRules(unittest.TestCase):
    def test_low_and_info_hygiene_rules_and_gate_tiering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                "import requests\n"
                "def fetch_bad(url):\n"
                "    assert url.startswith('https://')\n"
                "    try:\n"
                "        return requests.get(url)\n"
                "    except Exception:\n"
                "        pass\n"
                "def fetch_good(url):\n"
                "    if not url.startswith('https://'):\n"
                "        raise ValueError('bad scheme')\n"
                "    try:\n"
                "        return requests.get(url, timeout=5)\n"
                "    except requests.Timeout:\n"
                "        return None\n",
                encoding="utf-8",
            )
            rep = run_scan(root, selected_engines=["sast"])
            by_rule = {f.rule_id: f for f in rep.findings}

            self.assertIn("sast.cwe-400.http-missing-timeout", by_rule)
            self.assertEqual(by_rule["sast.cwe-400.http-missing-timeout"].severity, Severity.LOW)
            self.assertEqual(by_rule["sast.cwe-400.http-missing-timeout"].location.start_line, 5)

            self.assertIn("sast.cwe-703.bare-except-pass", by_rule)
            self.assertEqual(by_rule["sast.cwe-703.bare-except-pass"].severity, Severity.LOW)

            self.assertIn("sast.cwe-617.assert-in-code", by_rule)
            self.assertEqual(by_rule["sast.cwe-617.assert-in-code"].severity, Severity.INFO)

            # Default high gate passes on LOW/INFO findings; --fail-on low fails on the LOW findings
            hygiene = [
                f for f in rep.findings
                if f.rule_id in (
                    "sast.cwe-400.http-missing-timeout",
                    "sast.cwe-703.bare-except-pass",
                    "sast.cwe-617.assert-in-code",
                )
            ]
            self.assertTrue(evaluate_gate(hygiene, GatePolicy(fail_on_severity=Severity.HIGH)).passed)
            self.assertFalse(evaluate_gate(hygiene, GatePolicy(fail_on_severity=Severity.LOW)).passed)

    def test_assert_not_flagged_in_test_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "test_sample.py").write_text(
                "def test_ok():\n"
                "    assert 1 + 1 == 2\n",
                encoding="utf-8",
            )
            rep = run_scan(root, selected_engines=["sast"])
            self.assertNotIn("sast.cwe-617.assert-in-code", {f.rule_id for f in rep.findings})


if __name__ == "__main__":
    unittest.main()
