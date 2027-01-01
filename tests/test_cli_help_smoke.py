"""Smoke tests asserting --help succeeds cleanly on every PurpleGuard subcommand."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent

COMMANDS: tuple[tuple[str, ...], ...] = (
    ("--help",),
    ("scan", "--help"),
    ("init", "--help"),
    ("engines", "--help"),
    ("baseline", "--help"),
    ("baseline", "create", "--help"),
    ("sbom", "--help"),
    ("pentest", "--help"),
    ("pentest", "sign-scope", "--help"),
    ("pentest", "plan", "--help"),
    ("pentest", "record", "--help"),
    ("pentest", "retest", "--help"),
    ("osv-sync", "--help"),
    ("ci-comment", "--help"),
)


class TestCLIHelpSmoke(unittest.TestCase):
    def test_all_subcommands_help_exit_zero(self) -> None:
        for args in COMMANDS:
            with self.subTest(args=args):
                proc = subprocess.run(
                    [sys.executable, "-m", "purpleguard", *args],
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"purpleguard {' '.join(args)} failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
                )
                self.assertIn("usage:", proc.stdout.lower())


if __name__ == "__main__":
    unittest.main()
