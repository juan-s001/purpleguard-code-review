"""Phase 2: Tests for SCA lockfile parsing, offline OSV matching, and CycloneDX/SPDX SBOM generation."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from codereview.cli import main as codereview_cli
from purpleguard.cli import main as pg_cli
from purpleguard.engines.registry import run_scan
from purpleguard.engines.sca import discover_components, generate_sbom
from purpleguard.gate import EXIT_PASS


class TestSCAAndSBOM(unittest.TestCase):
    def test_parses_multi_ecosystem_lockfiles_and_generates_cyclonedx_and_spdx(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text(
                "PyYAML==5.3.1\nurllib3==1.26.19\n",
                encoding="utf-8",
            )
            (root / "package-lock.json").write_text(
                json.dumps(
                    {
                        "name": "demo",
                        "lockfileVersion": 3,
                        "packages": {
                            "": {"name": "demo", "version": "1.0.0"},
                            "node_modules/lodash": {"version": "4.17.20"},
                            "node_modules/minimist": {"version": "1.2.8"},
                        },
                    }
                ),
                encoding="utf-8",
            )
            (root / "go.mod").write_text(
                "module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/net v0.20.0\n",
                encoding="utf-8",
            )
            (root / "Cargo.lock").write_text(
                '[[package]]\nname = "hyper"\nversion = "0.14.27"\n',
                encoding="utf-8",
            )

            files = sorted(root.iterdir())
            comps = discover_components(root, files)
            purls = {c.purl for c in comps}
            self.assertIn("pkg:pypi/pyyaml@5.3.1", purls)
            self.assertIn("pkg:pypi/urllib3@1.26.19", purls)
            self.assertIn("pkg:npm/lodash@4.17.20", purls)
            self.assertIn("pkg:golang/golang.org/x/net@0.20.0", purls)
            self.assertIn("pkg:cargo/hyper@0.14.27", purls)

            # CycloneDX 1.5
            cdx = json.loads(generate_sbom(comps, fmt="cyclonedx", target_name="demo"))
            self.assertEqual(cdx["bomFormat"], "CycloneDX")
            self.assertEqual(cdx["specVersion"], "1.5")
            self.assertEqual(len(cdx["components"]), len(comps))

            # SPDX 2.3
            spdx = json.loads(generate_sbom(comps, fmt="spdx", target_name="demo"))
            self.assertEqual(spdx["spdxVersion"], "SPDX-2.3")
            self.assertEqual(len(spdx["packages"]), len(comps))

            # Offline SCA flags vulnerable versions (PyYAML 5.3.1, lodash 4.17.20, x/net 0.20.0)
            # and does NOT flag patched versions (urllib3 1.26.19, minimist 1.2.8)
            report = run_scan(root, selected_engines=["sca"])
            rules = {f.rule_id for f in report.findings}
            self.assertIn("sca.ghsa-8q59-q68h-6hv4", rules)
            self.assertIn("sca.ghsa-35jh-r3h4-6jhm", rules)
            self.assertIn("sca.go-2024-2687", rules)
            self.assertNotIn("sca.ghsa-g4mx-q9vg-27p4", rules)
            self.assertNotIn("sca.ghsa-xvch-5gv4-984h", rules)

            # Guardrail: requirements.txt must NOT be auto-bumped
            self.assertIn("PyYAML==5.3.1", (root / "requirements.txt").read_text(encoding="utf-8"))

    def test_custom_local_osv_bundle_and_sbom_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.lock").write_text(
                '[[package]]\nname = "hyper"\nversion = "0.14.27"\n',
                encoding="utf-8",
            )
            osv_file = root / "local-osv.json"
            osv_file.write_text(
                json.dumps(
                    {
                        "id": "RUSTSEC-2026-0001",
                        "summary": "Custom local OSV advisory for hyper",
                        "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-444"]},
                        "affected": [
                            {
                                "package": {"ecosystem": "crates.io", "name": "hyper"},
                                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.14.28"}]}],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            report = run_scan(root, selected_engines=["sca"], sca_advisory_db=osv_file)
            self.assertEqual(len(report.findings), 1)
            self.assertEqual(report.findings[0].rule_id, "sca.rustsec-2026-0001")
            self.assertIn("0.14.28", report.findings[0].remediation.summary)

            sbom_out = root / "sbom.cdx.json"
            rc_pg = pg_cli(["sbom", str(root), "--format", "cyclonedx", "-o", str(sbom_out)])
            self.assertEqual(rc_pg, EXIT_PASS)
            self.assertTrue(sbom_out.is_file())

            sbom_spdx = root / "sbom.spdx.json"
            rc_cr = codereview_cli(["security-sbom", str(root), "--format", "spdx", "-o", str(sbom_spdx)])
            self.assertEqual(rc_cr, 0)
            self.assertTrue(sbom_spdx.is_file())


if __name__ == "__main__":
    unittest.main()
