"""Regression tests for SCA coverage reporting, non-mutating config overrides, and CWE correlation."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from purpleguard.config import PurpleGuardConfig, SASTConfig, apply_rule_config
from purpleguard.correlation import _CWE_FAMILIES, correlate_findings
from purpleguard.engines.registry import ScanContext
from purpleguard.engines.sca import SCAEngine
from purpleguard.models import Evidence, Finding, Location, Remediation, Severity


class TestPr1CredibilityFixes(unittest.TestCase):
    def test_apply_rule_config_does_not_mutate_input_finding(self) -> None:
        orig = Finding(
            rule_id="sast.cwe-089.sql-injection",
            title="SQLi",
            cwe=["CWE-89"],
            engines=["sast"],
            severity=Severity.HIGH,
            confidence=0.9,
            location=Location(kind="source", path="app.py", start_line=10),
            evidence=[Evidence(engine="sast", summary="s")],
            remediation=Remediation(summary="fix"),
            fingerprint="fp-1",
        )
        cfg = PurpleGuardConfig(sast=SASTConfig(severity_overrides={"sast.cwe-089.sql-injection": Severity.MEDIUM}))
        out = apply_rule_config([orig], cfg)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].severity, Severity.MEDIUM)
        self.assertEqual(orig.severity, Severity.HIGH)
        self.assertIsNot(out[0], orig)

    def test_sca_reports_offline_coverage_gap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            req = root / "requirements.txt"
            req.write_text("pyyaml==5.3.1\nsome-completely-uncovered-pkg==1.2.3\n", encoding="utf-8")
            ctx = ScanContext(target=root, files=[req])
            res = SCAEngine().run(ctx)
        joined = "\n".join(res.notes)
        self.assertIn("Offline advisory coverage:", joined)
        self.assertIn("1/2 component(s) covered", joined)
        self.assertIn("1 component(s) had no advisory entries", joined)

    def test_correlation_expands_cwe_families(self) -> None:
        self.assertEqual(_CWE_FAMILIES["CWE-400"], "dos")
        self.assertEqual(_CWE_FAMILIES["CWE-200"], "info-disclosure")
        self.assertEqual(_CWE_FAMILIES["CWE-327"], "weak-crypto")
        a = Finding(
            rule_id="sast.cwe-327.weak-hash",
            title="MD5 used",
            cwe=["CWE-327"],
            engines=["sast"],
            severity=Severity.MEDIUM,
            confidence=0.8,
            location=Location(kind="source", path="crypto.py", start_line=5),
            evidence=[Evidence(engine="sast", summary="md5")],
            remediation=Remediation(summary="use sha256"),
            fingerprint="fp-a",
        )
        b = Finding(
            rule_id="sast.cwe-328.weak-hash",
            title="Weak hash",
            cwe=["CWE-328"],
            engines=["dast"],
            severity=Severity.MEDIUM,
            confidence=0.8,
            location=Location(kind="source", path="crypto.py", start_line=5),
            evidence=[Evidence(engine="dast", summary="weak hash")],
            remediation=Remediation(summary="use sha256"),
            fingerprint="fp-b",
        )
        merged = correlate_findings([a, b])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].status.value, "confirmed")


if __name__ == "__main__":
    unittest.main()
