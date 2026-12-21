"""Tests for explicit offline OSV advisory sync (`purpleguard osv-sync`)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from purpleguard.cli import main as pg_main
from purpleguard.engines.registry import run_scan
from purpleguard.osv_sync import normalize_ecosystem, sync_osv_ecosystems


def _build_sample_osv_zip(zip_path: Path) -> None:
    records = {
        "GHSA-django-range.json": {
            "id": "GHSA-django-range-001",
            "summary": "Django SQL injection in older 2.2.x release",
            "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-89"]},
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "Django"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}, {"fixed": "2.2.28"}]}],
                }
            ],
        },
        "GHSA-requests-exact.json": {
            "id": "GHSA-requests-exact-002",
            "summary": "Requests credential leak on redirect",
            "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-200"]},
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "requests"},
                    "versions": ["2.19.0", "2.19.1"],
                }
            ],
        },
        "GHSA-withdrawn.json": {
            "id": "GHSA-withdrawn-003",
            "withdrawn": "2024-01-01T00:00:00Z",
            "summary": "Withdrawn advisory must be skipped",
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "flask"},
                    "versions": ["0.12"],
                }
            ],
        },
    }
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, payload in records.items():
            zf.writestr(name, json.dumps(payload))


class TestOsvSync(unittest.TestCase):
    def test_normalize_ecosystem(self) -> None:
        self.assertEqual(normalize_ecosystem("pypi"), "PyPI")
        self.assertEqual(normalize_ecosystem("cargo"), "crates.io")
        self.assertEqual(normalize_ecosystem("golang"), "Go")
        with self.assertRaises(ValueError):
            normalize_ecosystem("unknown-eco")

    def test_sync_from_local_zip_compacts_skips_withdrawn_and_scans_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            zip_path = root / "pypi-all.zip"
            _build_sample_osv_zip(zip_path)
            cache_dir = root / "osv_cache"

            summary = sync_osv_ecosystems(
                ecosystems=["pypi"],
                output_dir=cache_dir,
                from_zip=zip_path,
            )
            self.assertEqual(summary["total_advisories"], 2)
            self.assertTrue((cache_dir / "pypi.osv.json").is_file())
            self.assertTrue((cache_dir / "sync-manifest.json").is_file())

            proj = root / "app"
            proj.mkdir()
            (proj / "requirements.txt").write_text(
                "django==2.2.0\nrequests==2.19.0\nflask==0.12\n",
                encoding="utf-8",
            )
            report = run_scan(proj, selected_engines=["sca"], sca_advisory_db=cache_dir)
            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("sca.ghsa-django-range-001", rule_ids)
            self.assertIn("sca.ghsa-requests-exact-002", rule_ids)
            self.assertNotIn("sca.ghsa-withdrawn-003", rule_ids)
            # External OSV DB loaded -> no minimal-DB warning
            self.assertFalse(any(n.startswith("WARNING:") for n in report.engine_results[0].notes))

    def test_cli_osv_sync_from_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            zip_path = root / "pypi.zip"
            _build_sample_osv_zip(zip_path)
            out_dir = root / "out"
            rc = pg_main(
                ["osv-sync", "--ecosystems", "PyPI", "--from-zip", str(zip_path), "--output", str(out_dir)]
            )
            self.assertEqual(rc, 0)
            manifest = json.loads((out_dir / "sync-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["total_advisories"], 2)


if __name__ == "__main__":
    unittest.main()
