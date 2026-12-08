"""Tests for purpleguard.toml rule configuration and --diff mode."""

from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest

from purpleguard.cli import main as pg_cli
from purpleguard.engines.registry import run_scan
from purpleguard.gate import EXIT_PASS, EXIT_POLICY_VIOLATION
from purpleguard.models import Severity


class TestPurpleGuardConfig(unittest.TestCase):
    def test_disable_override_per_file_ignores_and_custom_sinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "purpleguard.toml").write_text(
                '[sast]\n'
                'disable = ["sast.cwe-489.debug-enabled"]\n'
                '\n'
                '[sast.severity_overrides]\n'
                '"sast.cwe-327.weak-crypto" = "high"\n'
                '\n'
                '[sast.per_file_ignores]\n'
                '"tests/**" = ["sast.cwe-094.code-injection"]\n'
                '\n'
                '[sast.custom]\n'
                'extra_sql_sinks = ["db.raw_query"]\n'
                'extra_path_sanitizers = ["clean_filename"]\n'
                '\n'
                '[gate]\n'
                'fail_on = "high"\n',
                encoding="utf-8",
            )
            (root / "app.py").write_text(
                "import hashlib, os\n"
                "DEBUG = True\n"
                "def h(x):\n"
                "    return hashlib.md5(x).hexdigest()\n"
                "def q(db, uid):\n"
                "    db.raw_query(f'SELECT * FROM users WHERE id = {uid}')\n"
                "def read_safe(name):\n"
                "    safe = clean_filename(name)\n"
                "    p = os.path.join('/data', safe)\n"
                "    return open(p, 'r')\n",
                encoding="utf-8",
            )
            (root / "tests").mkdir()
            (root / "tests" / "test_eval.py").write_text(
                "def f(x):\n    return eval(x)\n",
                encoding="utf-8",
            )

            report = run_scan(root, selected_engines=["sast"])
            by_rule = {f.rule_id: f for f in report.findings}

            # Disabled rule must not appear
            self.assertNotIn("sast.cwe-489.debug-enabled", by_rule)
            # Per-file ignored rule in tests/ must not appear
            self.assertNotIn("sast.cwe-094.code-injection", by_rule)
            # Custom path sanitizer prevented path traversal false positive
            self.assertNotIn("sast.cwe-022.path-traversal", by_rule)
            # Custom SQL sink triggered CWE-89
            self.assertIn("sast.cwe-089.sql-injection", by_rule)
            # Severity override upgraded weak-crypto from medium to high
            self.assertIn("sast.cwe-327.weak-crypto", by_rule)
            self.assertEqual(by_rule["sast.cwe-327.weak-crypto"].severity, Severity.HIGH)

            # CLI respects gate.fail_on from purpleguard.toml
            rc = pg_cli(["scan", str(root), "--engines", "sast", "--format", "json"])
            self.assertEqual(rc, EXIT_POLICY_VIOLATION)


class TestDiffMode(unittest.TestCase):
    def test_diff_mode_scans_only_changed_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)

            # Commit a pre-existing vulnerable file on main
            (root / "legacy.py").write_text("def old(x):\n    return eval(x)\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "legacy.py"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "initial"], check=True, capture_output=True)

            # Create a feature branch and add a clean file
            subprocess.run(["git", "-C", str(root), "checkout", "-b", "feature"], check=True, capture_output=True)
            (root / "clean.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "clean.py"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "add clean"], check=True, capture_output=True)

            # Full scan catches legacy.py; --diff main scans only clean.py -> PASS
            full_report = run_scan(root, selected_engines=["sast"])
            self.assertEqual(len(full_report.findings), 1)

            diff_report = run_scan(root, selected_engines=["sast"], diff_base="main")
            self.assertEqual(diff_report.findings, [])

            rc = pg_cli(["scan", str(root), "--engines", "sast", "--diff", "main"])
            self.assertEqual(rc, EXIT_PASS)


if __name__ == "__main__":
    unittest.main()
