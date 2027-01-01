"""Integration tests (v1.0.0): the gaps closed by the integration pass.

- CLI exit-code mapping: tool errors -> 1, argparse usage errors -> 2,
  config errors -> 12 (standard/verdict.md).
- Golden suite wired into the CLI (``python -m codereview golden ...``).
- FR-11 escalation scan: changed paths matched against
  protocol/escalation.yaml in the review path.
- Lenient-profile lone Major -> APPROVE_WITH_COMMENTS (judgment call,
  see standard/verdict.md rule 4).
- Finding contract: ``status`` defaults to "open", ``verified`` to
  False, in the core validator (findings.validate_finding).
"""
import io
import json
import os
import sys
import tempfile
import unittest
import unittest.mock
from contextlib import redirect_stderr, redirect_stdout

from codereview.cli import main
from codereview.findings import make_finding, validate_finding
from codereview.inputs import CodeFile
from codereview.protocol import load_escalation_areas, scan_escalation
from codereview.reviewer import Reviewer
from codereview.verdict import compute_verdict


def _finding(severity="Minor", status="open", dimension="D1"):
    return make_finding(
        label="issue" if severity in ("Blocker", "Major", "Minor") else "suggestion",
        decoration=["blocking"] if severity in ("Blocker", "Major") else ["non-blocking"],
        severity=severity, dimension=dimension,
        location=[{"file": "a.py", "start": 1, "end": 1, "commit": None}],
        evidence="x = 1", explanation="test explanation",
        suggestion="fix it", confidence="high", rule="core.test",
        verified=True, status=status)


class TestExitCodes(unittest.TestCase):
    def test_missing_file_is_tool_error_1(self):
        with redirect_stderr(io.StringIO()):
            rc = main(["review", "/nonexistent/nope.py", "--model", "claude"])
        self.assertEqual(rc, 1)

    def test_unknown_model_is_tool_error_1(self):
        with redirect_stderr(io.StringIO()):
            rc = main(["review", "tests/fixtures/vulnerable_sample.py",
                       "--model", "no-such-model"])
        self.assertEqual(rc, 1)

    def test_missing_credential_is_tool_error_1(self):
        env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"}
        with unittest.mock.patch.dict(os.environ, env, clear=True):
            with redirect_stderr(io.StringIO()):
                rc = main(["review", "tests/fixtures/vulnerable_sample.py",
                           "--model", "claude"])
        self.assertEqual(rc, 1)

    def test_self_check_missing_file_is_tool_error_1(self):
        with redirect_stderr(io.StringIO()):
            rc = main(["self-check", "/nonexistent/nope.py"])
        self.assertEqual(rc, 1)

    def test_usage_error_still_exits_2(self):
        # argparse owns usage errors: no command, and a missing
        # required argument both exit 2, not 1.
        with self.assertRaises(SystemExit) as ctx:
            with redirect_stderr(io.StringIO()):
                main([])
        self.assertEqual(ctx.exception.code, 2)
        with self.assertRaises(SystemExit) as ctx:
            with redirect_stderr(io.StringIO()):
                main(["review"])
        self.assertEqual(ctx.exception.code, 2)

    def test_config_error_still_exits_12(self):
        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as fh:
            fh.write("review:\n  strictness: bogus\n")
            cfg_path = fh.name
        try:
            with redirect_stderr(io.StringIO()):
                rc = main(["review", "tests/fixtures/vulnerable_sample.py",
                           "--model", "claude", "--review-config", cfg_path])
        finally:
            os.unlink(cfg_path)
        self.assertEqual(rc, 12)


class TestGoldenCLI(unittest.TestCase):
    def test_golden_validate_exits_zero(self):
        with redirect_stdout(io.StringIO()):
            rc = main(["golden", "validate"])
        self.assertEqual(rc, 0)

    def test_golden_run_mock_single_case(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = main(["golden", "run", "--mock", "--case", "GC-01", "--repeat", "1"])
        self.assertEqual(rc, 0)
        self.assertIn("Cases: 1/1 passed", out.getvalue())

    def test_golden_run_mock_writes_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = os.path.join(tmp, "report.json")
            with redirect_stdout(io.StringIO()):
                rc = main(["golden", "run", "--mock", "--case", "GC-07",
                           "--repeat", "1", "--out", report])
            self.assertEqual(rc, 0)
            with open(report, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(data["summary"]["cases_total"], 1)
            self.assertEqual(data["summary"]["cases_passed"], 1)
            self.assertIn("NOT PROVEN", data["summary"]["cross_model_agreement"])

    def test_golden_run_unknown_case_is_tool_error_2(self):
        # The runner's own validation error path (exit 2).
        with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            rc = main(["golden", "run", "--mock", "--case", "GC-99"])
        self.assertEqual(rc, 2)


class TestEscalationScan(unittest.TestCase):
    def test_yaml_loads_all_areas(self):
        areas = load_escalation_areas()
        names = {a["name"] for a in areas}
        self.assertIn("authentication", names)
        self.assertIn("payments", names)
        self.assertIn("data migrations", names)
        self.assertIn("concurrency primitives", names)

    def test_auth_billing_migrations_crypto_match(self):
        self.assertEqual(scan_escalation(["src/auth/login.py"]), ["authentication"])
        self.assertEqual(scan_escalation(["src/billing/invoice.py"]), ["payments"])
        self.assertEqual(scan_escalation(["db/migrations/001_add_col.sql"]),
                         ["data migrations"])
        self.assertEqual(scan_escalation(["src/crypto/aes.py"]), ["cryptography"])
        self.assertEqual(scan_escalation(["src/webhooks/stripe.py"]), ["payments"])
        self.assertEqual(scan_escalation(["infra/main.tf"]),
                         ["infrastructure permissions"])
        self.assertEqual(scan_escalation(["pyproject.toml"]), ["new dependencies"])

    def test_plain_files_do_not_match(self):
        self.assertEqual(scan_escalation(["src/orders/summary.py"]), [])
        self.assertEqual(scan_escalation(["README.md"]), [])

    def test_config_extra_paths_match(self):
        touched = scan_escalation(["src/secrets/vault.py"],
                                  extra_paths=["**/secrets/**"])
        self.assertEqual(touched, ["configured escalation path"])
        touched = scan_escalation(["src/vault.py"], extra_paths=["vault"])
        self.assertEqual(touched, ["configured escalation path"])

    def test_block_does_not_match_lock(self):
        # Dogfood Dec 4: demo_block_injection.py touched "concurrency
        # primitives" because "block" contains "lock".
        self.assertEqual(scan_escalation(["demo_block_injection.py"]), [])
        self.assertEqual(scan_escalation(["src/locks/manager.py"]),
                         ["concurrency primitives"])
        self.assertEqual(scan_escalation(["src/lock.py"]),
                         ["concurrency primitives"])

    def test_design_does_not_match_sign(self):
        self.assertEqual(scan_escalation(["src/design/tokens.py"]), [])
        self.assertEqual(scan_escalation(["src/crypto/sign.py"]),
                         ["cryptography"])

    def test_fallback_matches_yaml(self):
        # DEFAULT_ESCALATION_AREAS must stay in sync with
        # protocol/escalation.yaml (protocol.py header says so).
        from codereview.protocol import DEFAULT_ESCALATION_AREAS
        yaml_areas = {(a["name"], tuple(a["paths"])) for a in load_escalation_areas()}
        default_areas = {(a["name"], tuple(a["paths"])) for a in DEFAULT_ESCALATION_AREAS}
        self.assertEqual(yaml_areas, default_areas)


class _MinorOnlyProvider:
    """Fake provider returning one Medium (Minor) finding, no blockers."""
    name = "fake"
    provider_name = "Fake (test)"
    model = "fake-1"

    def complete(self, prompt, system="", max_tokens=8192):
        return """## Summary
One minor style issue.
## Findings
### [Medium] Magic number — `login.py:3`
A literal needs a name.
**Fix:** Extract a named constant.
## What's good
- Clean structure.
## Verdict
Approve with comments
```json
{"verdict": "Approve with comments", "summary": "One minor style issue.",
 "findings": [
  {"severity": "Medium", "file": "login.py", "line": 3, "title": "Magic number",
   "explanation": "A literal needs a name.",
   "fix": "Extract a named constant.", "ref": "", "dimension": "Maintainability"}],
 "whats_good": ["Clean structure."]}
```
"""


class TestEscalationInReview(unittest.TestCase):
    def _review(self, path):
        files = [CodeFile(path=path, language="Python",
                          content="x = 1\n# comment\ny = 2\n")]
        return Reviewer(_MinorOnlyProvider()).review(
            files, description="Change the login handler.")

    def test_escalation_touch_with_no_blockers_needs_human(self):
        result = self._review("src/auth/login.py")
        self.assertTrue(result.escalation_touched)
        self.assertEqual(result.verdict_code, "NEEDS_HUMAN")

    def test_escalation_touch_with_no_findings_needs_human(self):
        # A clean change in an escalation area still needs a human.
        class _CleanProvider(_MinorOnlyProvider):
            def complete(self, prompt, system="", max_tokens=8192):
                return ("## Summary\nClean.\n## Findings\n\n"
                        "## What's good\n- Clean.\n## Verdict\nApprove\n"
                        "```json\n{\"verdict\": \"Approve\", \"summary\": \"Clean.\", "
                        "\"findings\": [], \"whats_good\": [\"Clean.\"]}\n```\n")
        files = [CodeFile(path="src/auth/login.py", language="Python",
                          content="x = 1\n")]
        result = Reviewer(_CleanProvider()).review(
            files, description="Change the login handler.")
        self.assertTrue(result.escalation_touched)
        self.assertEqual(result.verdict_code, "NEEDS_HUMAN")

    def test_no_escalation_touch_approves_with_comments(self):
        result = self._review("src/orders/summary.py")
        self.assertFalse(result.escalation_touched)
        self.assertEqual(result.verdict_code, "APPROVE_WITH_COMMENTS")


class TestLenientMajorVerdict(unittest.TestCase):
    def test_lone_open_major_in_lenient_approves_with_comments(self):
        # Judgment call (standard/verdict.md rule 4): a Major does not
        # block in lenient, so it is a non-blocking finding and must
        # yield APPROVE_WITH_COMMENTS, not fall through to APPROVE.
        v, trace = compute_verdict([_finding("Major")], profile="lenient")
        self.assertEqual(v, "APPROVE_WITH_COMMENTS")
        self.assertTrue(any("rule 4" in t for t in trace))

    def test_lone_open_major_in_lenient_does_not_approve_clean(self):
        v, _ = compute_verdict([_finding("Major")], profile="lenient")
        self.assertNotEqual(v, "APPROVE")

    def test_lenient_major_plus_minor_still_comments(self):
        v, _ = compute_verdict([_finding("Major"), _finding("Minor")],
                               profile="lenient")
        self.assertEqual(v, "APPROVE_WITH_COMMENTS")


class TestFindingDefaults(unittest.TestCase):
    def test_missing_status_defaults_to_open(self):
        d = _finding("Minor").to_dict()
        del d["status"]
        self.assertEqual(validate_finding(d), [])

    def test_missing_verified_defaults_to_false(self):
        d = _finding("Minor").to_dict()
        del d["verified"]
        self.assertEqual(validate_finding(d), [])

    def test_missing_status_and_verified_both_valid(self):
        d = _finding("Minor").to_dict()
        del d["status"]
        del d["verified"]
        self.assertEqual(validate_finding(d), [])

    def test_explicit_invalid_status_still_rejected(self):
        d = _finding("Minor").to_dict()
        d["status"] = "bogus"
        self.assertTrue(any("status" in e for e in validate_finding(d)))


class TestCiWrapper(unittest.TestCase):
    """adapters/cli/codereview-ci must pass verdict exit codes through
    (0/10/11/12) and map only real tool/usage failures to 1.

    Uses a fake ``python3`` on PATH that answers the review call with
    a canned REQUEST_CHANGES report (exit 10) and delegates anything
    else to the real interpreter.
    """
    def _run_wrapper(self, args, fake_report=None):
        import subprocess
        repo = os.path.join(os.path.dirname(__file__), "..")
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            if fake_report is not None:
                bindir = os.path.join(tmp, "bin")
                os.makedirs(bindir)
                report_path = os.path.join(tmp, "canned.json")
                with open(report_path, "w") as fh:
                    fh.write(fake_report)
                fake = os.path.join(bindir, "python3")
                exe_posix = sys.executable.replace("\\", "/")
                with open(fake, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write("#!/bin/sh\n")
                    fh.write('for a in "$@"; do if [ "$a" = review ]; then '
                             'cat "$FAKE_REPORT"; exit 10; fi; done\n')
                    fh.write(f'exec "{exe_posix}" "$@"\n')
                os.chmod(fake, 0o755)
                env["PATH"] = bindir + os.pathsep + env["PATH"]
                env["FAKE_REPORT"] = report_path
            proc = subprocess.run(
                ["sh", os.path.join(repo, "adapters", "cli", "codereview-ci")] + args,
                capture_output=True, text=True, cwd=repo, env=env, timeout=60)
            return proc

    def test_verdict_exit_code_passes_through(self):
        canned = json.dumps({
            "intent": {"summary": "x", "missing": False},
            "verdict": {"verdict": "REQUEST_CHANGES", "trace": ["rule 1"],
                        "escalation_touched": False},
            "findings": [{"id": "f-0001",
                          "fingerprint": "r:f:s:0123456789ab",
                          "label": "issue", "decoration": ["blocking"],
                          "severity": "Blocker", "dimension": "D5",
                          "location": [{"file": "a.py", "start": 1, "end": 1,
                                        "commit": None}],
                          "evidence": "x", "explanation": "e",
                          "suggestion": "s", "confidence": "high",
                          "rule": "r", "verified": False, "status": "open"}],
            "dimension_status": {}, "not_reviewed": [], "versions": {},
            "config_hash": "", "usage": {}, "run_log": []})
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "review.json")
            proc = self._run_wrapper(
                ["--model", "claude", "--target", "a.py", "--out", out],
                fake_report=canned)
            self.assertEqual(proc.returncode, 10)
            self.assertIn("REQUEST_CHANGES", proc.stdout)
            with open(out, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(data["verdict"]["verdict"], "REQUEST_CHANGES")

    def test_tool_error_maps_to_1(self):
        proc = self._run_wrapper(
            ["--model", "claude", "--target", "/nonexistent/nope.py"])
        self.assertEqual(proc.returncode, 1)


if __name__ == "__main__":
    unittest.main()
