"""Unit tests for PEP 440 / Go semver ordering, ranged requirements parsing, and snapshot freshness."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from purpleguard.engines.sca import (
    _is_version_affected,
    _parse_requirements_txt,
    _parsed_version_key,
    _snapshot_age_days,
)


class TestSCAVersionsAndParsing(unittest.TestCase):
    def test_pep440_prerelease_and_post_ordering(self) -> None:
        self.assertLess(_parsed_version_key("1.0.0.dev1"), _parsed_version_key("1.0.0a1"))
        self.assertLess(_parsed_version_key("1.0.0a1"), _parsed_version_key("1.0.0b1"))
        self.assertLess(_parsed_version_key("1.0.0b1"), _parsed_version_key("1.0.0rc1"))
        self.assertLess(_parsed_version_key("1.26.18rc1"), _parsed_version_key("1.26.18"))
        self.assertLess(_parsed_version_key("2.0.0a1"), _parsed_version_key("2.0.0"))
        self.assertGreater(_parsed_version_key("1.0.0.post1"), _parsed_version_key("1.0.0"))
        self.assertEqual(_parsed_version_key("1.0"), _parsed_version_key("1.0.0"))
        self.assertEqual(_parsed_version_key("1.0.0+local1"), _parsed_version_key("1.0.0"))

    def test_go_semver_ordering(self) -> None:
        self.assertLess(_parsed_version_key("v0.22.0"), _parsed_version_key("v0.23.0"))
        self.assertLess(_parsed_version_key("v0.23.0-rc.1"), _parsed_version_key("v0.23.0"))
        self.assertTrue(_is_version_affected("1.26.18rc1", "0", "1.26.18"))
        self.assertFalse(_is_version_affected("1.26.18", "0", "1.26.18"))

    def test_requirements_txt_parses_ranged_and_markers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text(
                "requests>=2.28,<2.32; python_version >= '3.10'\n"
                "django~=3.2.0\n"
                "pyyaml==5.3.1  # pinned\n",
                encoding="utf-8",
            )
            comps = _parse_requirements_txt(req, "requirements.txt")
            by_name = {c.name.lower(): c.version for c in comps}
            self.assertEqual(by_name, {"requests": "2.28", "django": "3.2.0", "pyyaml": "5.3.1"})

    def test_snapshot_age_days_envelope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old_ts = (datetime.now(timezone.utc) - timedelta(days=45)).strftime("%Y-%m-%dT%H:%M:%SZ")
            snap = Path(tmp) / "advisories.osv.json"
            snap.write_text(json.dumps({"generated_at": old_ts, "advisories": []}), encoding="utf-8")
            gen, age = _snapshot_age_days(snap)
            self.assertEqual(gen, old_ts)
            assert age is not None
            self.assertGreaterEqual(age, 44)


if __name__ == "__main__":
    unittest.main()
