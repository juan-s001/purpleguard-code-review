"""Guardrail test ensuring VERSION, pyproject.toml, purpleguard.__version__, and CHANGELOG stay in sync."""

from __future__ import annotations

from pathlib import Path
import re
import tomllib
import unittest

import purpleguard

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestVersionSync(unittest.TestCase):
    def test_all_version_sources_match(self) -> None:
        version_file = (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip()
        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        pyproject_version = pyproject["project"]["version"]
        pkg_version = purpleguard.__version__

        changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        m = re.search(r"^##\s+(\d+\.\d+\.\d+)\b", changelog, re.MULTILINE)
        self.assertIsNotNone(m, "CHANGELOG.md missing top release heading '## X.Y.Z'")
        assert m is not None
        changelog_version = m.group(1)

        self.assertEqual(pyproject_version, version_file)
        self.assertEqual(pkg_version, version_file)
        self.assertEqual(changelog_version, version_file)


if __name__ == "__main__":
    unittest.main()
