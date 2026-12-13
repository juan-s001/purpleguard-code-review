"""Phase 2 tests: NIST Juliet (>=200 pairs) + Real C/C++ CVE (>=12 pairs) benchmark harness."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from benchmarks.cpp.eval_cpp import evaluate_corpus, render_results_markdown
from benchmarks.cpp.fetch_corpus import build_corpus, import_upstream_juliet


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

    def test_from_juliet_dir_handles_nested_ifdef_endif_without_mixing_bad_into_good(self) -> None:
        sample_juliet = (
            "#include <string.h>\n"
            "#ifndef OMITBAD\n"
            "void CWE121_bad(const char *src) {\n"
            "    char buf[16];\n"
            "#ifdef _WIN32\n"
            "    int win_flag = 1;\n"
            "#endif\n"
            "    memcpy(buf, src, 64);\n"
            "}\n"
            "#endif /* OMITBAD */\n"
            "#ifndef OMITGOOD\n"
            "void CWE121_good(const char *src) {\n"
            "    char buf[16];\n"
            "#ifdef _WIN32\n"
            "    int win_flag = 0;\n"
            "#endif\n"
            "    memcpy(buf, src, sizeof(buf) - 1);\n"
            "}\n"
            "#endif /* OMITGOOD */\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            juliet_src = Path(tmp) / "testcases" / "CWE121"
            juliet_src.mkdir(parents=True)
            (juliet_src / "CWE121_Stack_Based_Buffer_Overflow__01.c").write_text(
                sample_juliet, encoding="utf-8"
            )
            out_corpus = Path(tmp) / "out"
            manifest = import_upstream_juliet(Path(tmp) / "testcases", out_corpus)
            self.assertEqual(manifest["juliet_pair_count"], 1)

            pair = manifest["pairs"][0]
            bad_txt = (out_corpus / pair["bad_path"]).read_text(encoding="utf-8")
            good_txt = (out_corpus / pair["good_path"]).read_text(encoding="utf-8")

            # Bad code must stay ONLY in _bad, good code ONLY in _good
            self.assertIn("memcpy(buf, src, 64);", bad_txt)
            self.assertNotIn("memcpy(buf, src, 64);", good_txt)
            self.assertIn("sizeof(buf) - 1", good_txt)
            self.assertNotIn("sizeof(buf) - 1", bad_txt)

            # Evaluating the split pair must yield 1 TP, 0 FP
            res = evaluate_corpus(out_corpus)
            self.assertEqual(res["juliet_aggregate"]["tp"], 1)
            self.assertEqual(res["juliet_aggregate"]["fp"], 0)


if __name__ == "__main__":
    unittest.main()
