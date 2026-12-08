"""Tests for cross-engine correlation, guardrails, baselines, CI gate, and CLI."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from purpleguard.baseline import BaselineEntry, apply_baseline, create_baseline, load_baseline
from purpleguard.cli import main as cli_main
from purpleguard.correlation import correlate_findings
from purpleguard.engines.registry import get_all_engines, run_scan
from purpleguard.gate import EXIT_CONFIG_OR_GUARDRAIL_ERROR, EXIT_PASS, EXIT_POLICY_VIOLATION
from purpleguard.guardrails import (
    GuardrailViolation,
    sign_pentest_scope,
    validate_dast_target,
    validate_iast_environment,
    validate_pentest_scope,
)
from purpleguard.models import (
    EngineStatus,
    Evidence,
    Finding,
    FindingStatus,
    Location,
    Remediation,
    Severity,
    compute_fingerprint,
)

FAKE_GH_PAT = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"


class TestCorrelation(unittest.TestCase):
    def test_secrets_and_iac_agree_into_one_confirmed_finding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            df = root / "Dockerfile"
            df.write_text(
                "FROM python:3.12-slim\n"
                "USER appuser\n"
                f"ENV GITHUB_TOKEN={FAKE_GH_PAT}\n",
                encoding="utf-8",
            )
            report = run_scan(root, selected_engines=["secrets", "iac"])
            # Both engines flag line 3 for CWE-798 -> correlated into 1 confirmed finding!
            self.assertEqual(len(report.findings), 1)
            finding = report.findings[0]
            self.assertEqual(finding.status, FindingStatus.CONFIRMED)
            self.assertEqual(set(finding.engines), {"secrets", "iac"})
            self.assertGreater(finding.confidence, 0.96)
            self.assertEqual(len(finding.evidence), 2)

    def test_asymmetric_dast_miss_never_deletes_sast_finding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = root / "app.py"
            app.write_text(
                "def search(cursor, q):\n    cursor.execute(f'SELECT * FROM items WHERE name = {q}')\n",
                encoding="utf-8",
            )
            # Run SAST + DAST (DAST stub returns 0 findings)
            report = run_scan(
                root,
                selected_engines=["sast", "dast"],
                dast_target_url="http://127.0.0.1:8080",
            )
            self.assertEqual(len(report.findings), 1)
            self.assertEqual(report.findings[0].rule_id, "sast.cwe-089.sql-injection")
            self.assertEqual(report.findings[0].engines, ["sast"])

    def test_sast_and_dast_correlate_on_endpoint_and_cwe(self) -> None:
        sast_f = Finding(
            rule_id="sast.cwe-089.sql-injection",
            title="SQLi",
            cwe=["CWE-89"],
            engines=["sast"],
            severity=Severity.HIGH,
            confidence=0.80,
            location=Location(kind="source", path="api.py", start_line=10, endpoint="GET /users", parameter="id"),
            evidence=[Evidence(engine="sast", summary="Concatenated SQL")],
            remediation=Remediation(summary="Parameterize"),
            fingerprint=compute_fingerprint("sast.cwe-089.sql-injection", "api.py", "10"),
        )
        dast_f = Finding(
            rule_id="dast.sqli-error",
            title="Runtime SQL error",
            cwe=["CWE-89"],
            engines=["dast"],
            severity=Severity.HIGH,
            confidence=0.75,
            location=Location(kind="endpoint", endpoint="GET /users", parameter="id"),
            evidence=[Evidence(engine="dast", summary="DB syntax error on probe")],
            remediation=Remediation(summary="Parameterize"),
            fingerprint=compute_fingerprint("dast.sqli-error", None, "GET /users|id"),
        )
        correlated = correlate_findings([sast_f, dast_f])
        self.assertEqual(len(correlated), 1)
        self.assertEqual(correlated[0].status, FindingStatus.CONFIRMED)
        self.assertEqual(correlated[0].engines, ["sast", "dast"])
        self.assertAlmostEqual(correlated[0].confidence, 0.95, places=4)


class TestGuardrailsAndStubs(unittest.TestCase):
    def test_dast_blocks_non_localhost_by_default(self) -> None:
        validate_dast_target("http://localhost:3000")
        validate_dast_target("http://127.0.0.1:8080")
        with self.assertRaises(GuardrailViolation):
            validate_dast_target("https://example.com")
        # Explicit allowlist permits it
        validate_dast_target("https://staging.example.com", allow_remote=True)

    def test_iast_blocks_production_and_requires_opt_in(self) -> None:
        with self.assertRaises(GuardrailViolation):
            validate_iast_environment({}, opt_in_flag=False)
        with self.assertRaises(GuardrailViolation):
            validate_iast_environment({"NODE_ENV": "production"}, opt_in_flag=True)
        with self.assertRaises(GuardrailViolation):
            validate_iast_environment({"ENV": "prod"}, opt_in_flag=True)
        # Safe test environment passes
        validate_iast_environment({"ENV": "test"}, opt_in_flag=True)

    def test_pentest_requires_valid_unexpired_signed_scope(self) -> None:
        key_hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        with tempfile.TemporaryDirectory() as tmp:
            scope_path = Path(tmp) / "scope.json"
            future = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
            scope = {
                "targets": ["http://localhost:8080"],
                "allowed_methods": ["GET", "HEAD"],
                "expires_at": future,
                "signer": "sec-lead@example.com",
            }
            scope["signature"] = sign_pentest_scope(scope, key_hex)
            scope_path.write_text(json.dumps(scope), encoding="utf-8")

            # Valid scope passes
            verified = validate_pentest_scope(scope_path, key_hex=key_hex)
            self.assertEqual(verified["signer"], "sec-lead@example.com")

            # Missing scope fails
            with self.assertRaises(GuardrailViolation):
                validate_pentest_scope(None, key_hex=key_hex)

            # Tampered scope fails
            scope["targets"].append("https://prod.example.com")
            scope_path.write_text(json.dumps(scope), encoding="utf-8")
            with self.assertRaises(GuardrailViolation):
                validate_pentest_scope(scope_path, key_hex=key_hex)

            # Expired scope fails
            past = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
            expired_scope = {
                "targets": ["http://localhost:8080"],
                "allowed_methods": ["GET"],
                "expires_at": past,
                "signer": "sec-lead@example.com",
            }
            expired_scope["signature"] = sign_pentest_scope(expired_scope, key_hex)
            scope_path.write_text(json.dumps(expired_scope), encoding="utf-8")
            with self.assertRaises(GuardrailViolation):
                validate_pentest_scope(scope_path, key_hex=key_hex)

    def test_stubs_report_stub_status_and_never_fake_findings(self) -> None:
        engines = {e.engine_id: e for e in get_all_engines()}
        self.assertEqual(len(engines), 7)
        for ready_id in ("sast", "secrets", "iac", "sca"):
            self.assertEqual(engines[ready_id].status, EngineStatus.READY)
        for stub_id in ("dast", "iast", "pentest"):
            self.assertEqual(engines[stub_id].status, EngineStatus.STUB)


class TestBaselineAndCLI(unittest.TestCase):
    def test_cli_scan_baseline_expiration_and_sarif_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vuln = root / "vuln.py"
            vuln.write_text("def f(x):\n    return eval(x)\n", encoding="utf-8")
            baseline_file = root / ".purpleguard-baseline.json"
            sarif_file = root / "out.sarif"

            # Without baseline -> fails CI gate (exit 1)
            rc = cli_main(["scan", str(root), "--format", "sarif", "-o", str(sarif_file)])
            self.assertEqual(rc, EXIT_POLICY_VIOLATION)
            sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 1)

            # Create baseline -> exit 0
            rc_base = cli_main(["baseline", "create", str(root), "-o", str(baseline_file)])
            self.assertEqual(rc_base, EXIT_PASS)

            # Scan with baseline -> passes CI gate (exit 0)
            rc_pass = cli_main(["scan", str(root), "--baseline", str(baseline_file), "--format", "json"])
            self.assertEqual(rc_pass, EXIT_PASS)

            # Expired baseline entry re-surfaces finding as active
            entries = load_baseline(baseline_file)
            fp = next(iter(entries.keys()))
            entries[fp] = BaselineEntry(
                fingerprint=fp,
                rule_id=entries[fp].rule_id,
                path=entries[fp].path,
                expires_at="2020-01-01T00:00:00Z",
            )
            report = run_scan(root, selected_engines=["sast"])
            res = apply_baseline(report.findings, entries)
            self.assertEqual(len(res.new_findings), 1)
            self.assertEqual(res.expired_fingerprints, [fp])

    def test_cli_guardrail_violation_returns_exit_code_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rc = cli_main(["scan", tmp, "--engines", "dast", "--dast-url", "https://example.com"])
            self.assertEqual(rc, EXIT_CONFIG_OR_GUARDRAIL_ERROR)

            rc_pentest = cli_main(["scan", tmp, "--engines", "pentest"])
            self.assertEqual(rc_pentest, EXIT_CONFIG_OR_GUARDRAIL_ERROR)


if __name__ == "__main__":
    unittest.main()
