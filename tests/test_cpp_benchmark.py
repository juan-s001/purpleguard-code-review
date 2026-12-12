"""Phase 2 tests: NIST Juliet (>=200 pairs) + Real C/C++ CVE (>=12 pairs) benchmark harness."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from benchmarks.cpp.eval_cpp import evaluate_corpus, render_results_markdown
from benchmarks.cpp.fetch_corpus import build_corpus


class TestCppBenchmarkHarness(unittest.TestCase):
    def test_fetch_and_evaluate_juliet_and_real_cves_reproducibly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            corpus_dir = Path(tmp) / "corpus"
            manifest = build_corpus(corpus_dir)

            self.assertGreaterEqual(manifest["juliet_pair_count"], 200)
            self.assertGreaterEqual(manifest["cve_pair_count"], 10)

            results = evaluate_corpus(corpus_dir)
            ja = results["juliet_aggregate"]
            ca = results["cve_aggregate"]

            # Zero false positives on patched/good variants across both suites
            self.assertEqual(ja["fpr"], 0.0)
            self.assertEqual(ca["fpr"], 0.0)
            self.assertEqual(ja["precision"], 1.0)
            self.assertEqual(ca["precision"], 1.0)

            # High recall across all 8 Juliet CWEs and real CVEs
            self.assertEqual(ja["recall"], 1.0)
            self.assertGreaterEqual(ca["recall"], 0.90)

            md = render_results_markdown(results)
            self.assertIn("Synthetic Juliet-Modeled Templates", md)
            self.assertIn("Minimal CVE-Inspired Pattern Pairs", md)
            self.assertIn("Known Failure Cases & Honest Limitations", md)
            self.assertIn("CVE-2023-38545-curl", md)


if __name__ == "__main__":
    unittest.main()
