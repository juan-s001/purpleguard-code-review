"""Contract tests for PurpleGuard CLI exit codes (0 pass, 1 policy violation, 2 config/guardrail error, 3 internal error)."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from purpleguard import __version__
from purpleguard.gate import (
    EXIT_CONFIG_OR_GUARDRAIL_ERROR,
    EXIT_INTERNAL_ERROR,
    EXIT_PASS,
    EXIT_POLICY_VIOLATION,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestExitCodes(unittest.TestCase):
    def test_exit_code_constants(self) -> None:
        self.assertEqual(EXIT_PASS, 0)
        self.assertEqual(EXIT_POLICY_VIOLATION, 1)
        self.assertEqual(EXIT_CONFIG_OR_GUARDRAIL_ERROR, 2)
        self.assertEqual(EXIT_INTERNAL_ERROR, 3)

    def test_version_flag_matches_package_version(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "purpleguard", "--version"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), f"purpleguard {__version__}")

    def test_help_flag_exits_0(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "purpleguard", "--help"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("osv-sync", proc.stdout)

    def test_clean_scan_exits_0_and_vuln_fixture_exits_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clean = Path(tmp) / "clean.py"
            clean.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
            proc_clean = subprocess.run(
                [sys.executable, "-m", "purpleguard", "scan", str(clean), "--engines", "sast", "--fail-on", "high"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_clean.returncode, EXIT_PASS, proc_clean.stdout + proc_clean.stderr)

        vuln = REPO_ROOT / "tests" / "fixtures" / "vulnerable_sample.py"
        proc_vuln = subprocess.run(
            [sys.executable, "-m", "purpleguard", "scan", str(vuln), "--engines", "sast", "--fail-on", "high"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_vuln.returncode, EXIT_POLICY_VIOLATION, proc_vuln.stdout + proc_vuln.stderr)

    def test_invalid_config_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_cfg = Path(tmp) / "purpleguard.toml"
            bad_cfg.write_text("[broken toml ===", encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-m", "purpleguard", "scan", tmp, "--config", str(bad_cfg), "--engines", "sast"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, EXIT_CONFIG_OR_GUARDRAIL_ERROR, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
