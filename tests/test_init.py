"""Tests for the `purpleguard init` starter config generator."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest

from purpleguard.gate import EXIT_CONFIG_OR_GUARDRAIL_ERROR, EXIT_PASS

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestInitCommand(unittest.TestCase):
    def test_init_writes_valid_toml_and_refuses_overwrite_without_force(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "purpleguard.toml"
            proc1 = subprocess.run(
                [sys.executable, "-m", "purpleguard", "init", "--output", str(cfg_path)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc1.returncode, EXIT_PASS, proc1.stderr)
            self.assertTrue(cfg_path.is_file())
            parsed = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["gate"]["fail_on"], "high")

            # Second init without --force must exit 2 and preserve existing content
            cfg_path.write_text("[gate]\nfail_on = \"critical\"\n", encoding="utf-8")
            proc2 = subprocess.run(
                [sys.executable, "-m", "purpleguard", "init", "--output", str(cfg_path)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc2.returncode, EXIT_CONFIG_OR_GUARDRAIL_ERROR)
            self.assertIn("critical", cfg_path.read_text(encoding="utf-8"))

            # With --force it overwrites cleanly
            proc3 = subprocess.run(
                [sys.executable, "-m", "purpleguard", "init", "--output", str(cfg_path), "--force"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc3.returncode, EXIT_PASS, proc3.stderr)
            self.assertEqual(
                tomllib.loads(cfg_path.read_text(encoding="utf-8"))["gate"]["fail_on"],
                "high",
            )


if __name__ == "__main__":
    unittest.main()
