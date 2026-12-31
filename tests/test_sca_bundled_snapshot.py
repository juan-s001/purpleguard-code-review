"""Tests verifying SCA detects known CVEs out of the box via the bundled offline snapshot."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from purpleguard.engines.sca import SCAEngine
from purpleguard.models import ScanContext


class TestSCABundledSnapshot(unittest.TestCase):
    def test_detects_known_vulnerable_deps_without_extra_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            req = root / "requirements.txt"
            req.write_text("requests==2.25.0\ndjango==3.2.0\n", encoding="utf-8")
            pkg_lock = root / "package-lock.json"
            pkg_lock.write_text(
                '{"name":"demo","lockfileVersion":2,"packages":{"node_modules/axios":{"version":"0.21.1"}}}',
                encoding="utf-8",
            )
            ctx = ScanContext(target=root, files=[req, pkg_lock])
            result = SCAEngine().run(ctx)

            rule_ids = {f.rule_id for f in result.findings}
            self.assertIn("sca.ghsa-j8r2-6x86-q33q", rule_ids)  # requests
            self.assertIn("sca.ghsa-6c3j-c64m-qhgq", rule_ids)  # django
            self.assertIn("sca.ghsa-wf5p-g6vw-rhxx", rule_ids)  # axios
            self.assertTrue(
                any("bundled offline OSV snapshot" in note for note in result.notes),
                result.notes,
            )


if __name__ == "__main__":
    unittest.main()
