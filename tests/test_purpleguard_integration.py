"""Integration tests for PurpleGuard inside purpleguard (code-review)."""

from __future__ import annotations

from pathlib import Path
import unittest

from codereview.cli import main as codereview_cli
from codereview.inputs import CodeFile, load_target
from codereview.providers.base import Provider
from codereview.purpleguard_bridge import run_purpleguard_on_codefiles
from codereview.render import render_json, render_markdown, render_sarif
from codereview.reviewer import Reviewer

REPO_ROOT = Path(__file__).resolve().parent.parent
FAKE_GH_PAT = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


class _CleanFakeProvider(Provider):
    """Fake model that always returns Approve with zero findings."""

    name = "fake-clean"
    model = "fake-clean-1"

    def complete(self, prompt: str, system: str, max_tokens: int = 4096) -> str:
        return (
            "## Summary\nLooks fine.\n\n"
            "## Findings\nNone.\n\n"
            "## What's good\n- Clean structure.\n\n"
            "## Verdict\nApprove\n\n"
            '```json\n{"verdict": "Approve", "summary": "Looks fine.", "findings": [], "whats_good": ["Clean"]}\n```\n'
        )


class TestPurpleGuardIntegration(unittest.TestCase):
    def test_bridge_flags_vulnerable_fixture_and_redacts_secret(self) -> None:
        fixture = REPO_ROOT / "tests" / "fixtures" / "vulnerable_sample.py"
        files = load_target(str(fixture))
        findings = run_purpleguard_on_codefiles(files)

        rules = {f.rule for f in findings}
        self.assertIn("purpleguard.sast.cwe-089.sql-injection", rules)
        self.assertIn("purpleguard.secrets.generic-assignment", rules)
        for f in findings:
            self.assertEqual(f.dimension, "D5")
            self.assertTrue(f.verified)
            # Raw secret from fixture must never appear unredacted
            self.assertNotIn("hunter2-prod-password", f.evidence)
            self.assertNotIn("hunter2-prod-password", f.explanation)

    def test_reviewer_with_purpleguard_overrides_clean_llm_to_request_changes(self) -> None:
        fixture = REPO_ROOT / "tests" / "fixtures" / "vulnerable_sample.py"
        files = load_target(str(fixture))
        reviewer = Reviewer(_CleanFakeProvider(), strictness="strict", repo_root=str(REPO_ROOT))

        # Even though the fake LLM says "Approve", PurpleGuard's deterministic D5 findings
        # force REQUEST_CHANGES via compute_verdict!
        result = reviewer.review(files, purpleguard=True)
        self.assertEqual(result.verdict_code, "REQUEST_CHANGES")
        self.assertEqual(result.dimension_status["D5"]["status"], "reviewed")

        report = result.to_report_dict()
        for rendered in (render_json(report), render_markdown(report), render_sarif(report)):
            self.assertNotIn("hunter2-prod-password", rendered)

    def test_multilang_and_cross_engine_correlation_through_bridge(self) -> None:
        files = [
            CodeFile(path="web/app.ts", content="db.query(`SELECT * FROM users WHERE id = ${id}`);\n", language="TypeScript"),
            CodeFile(path="svc/main.go", content="cfg := &tls.Config{InsecureSkipVerify: true}\n", language="Go"),
            CodeFile(path="core/buf.c", content="strcpy(dst, src);\n", language="C"),
            CodeFile(
                path="Dockerfile",
                content=f"FROM python:3.12-slim\nUSER appuser\nHEALTHCHECK CMD true\nENV GITHUB_TOKEN={FAKE_GH_PAT}\n",
                language="Dockerfile",
            ),
        ]
        findings = run_purpleguard_on_codefiles(files)
        rules = {f.rule for f in findings}
        self.assertIn("purpleguard.sast.js.cwe-089.sql-injection", rules)
        self.assertIn("purpleguard.sast.go.cwe-295.improper-cert-validation", rules)
        self.assertIn("purpleguard.sast.c.cwe-120.buffer-overflow", rules)

        # Dockerfile secret flagged by both secrets + iac -> 1 CONFIRMED finding, redacted
        docker_findings = [f for f in findings if f.location[0]["file"] == "Dockerfile"]
        self.assertEqual(len(docker_findings), 1)
        self.assertIn("[CONFIRMED]", docker_findings[0].explanation)
        self.assertIn("[ROTATE-FIRST]", docker_findings[0].suggestion)
        self.assertNotIn(FAKE_GH_PAT, docker_findings[0].evidence)

    def test_cli_security_engines_and_security_scan(self) -> None:
        rc_eng = codereview_cli(["security-engines"])
        self.assertEqual(rc_eng, 0)

        fixture = str(REPO_ROOT / "tests" / "fixtures" / "vulnerable_sample.py")
        rc_scan = codereview_cli(["security-scan", fixture, "--format", "json"])
        self.assertEqual(rc_scan, 1)


if __name__ == "__main__":
    unittest.main()
