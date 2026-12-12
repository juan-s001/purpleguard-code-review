"""Phase 1 tests: C/C++ AST & memory-safety taint analyzers + SARIF codeFlows."""

from __future__ import annotations

import json
from pathlib import Path
import unittest

from purpleguard.engines.registry import run_scan
from purpleguard.reporters import format_sarif

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "cpp"


class TestCppASTEngine(unittest.TestCase):
    def test_vulnerable_cpp_fixture_catches_all_5_analyzers_without_duplicates(self) -> None:
        vuln = FIXTURES_DIR / "vulnerable_memory.cpp"
        report = run_scan(vuln, selected_engines=["sast"])
        self.assertEqual(report.errors, [])

        rules = [f.rule_id for f in report.findings]
        rule_set = set(rules)

        # All 5 analyzers must fire on their respective vulnerable functions
        self.assertIn("sast.cpp.cwe-190.int-overflow-alloc", rule_set)
        self.assertIn("sast.cpp.cwe-787.buffer-overflow", rule_set)
        self.assertIn("sast.cpp.cwe-416.use-after-free", rule_set)
        self.assertIn("sast.cpp.cwe-415.double-free", rule_set)
        self.assertIn("sast.cpp.cwe-404.resource-leak", rule_set)
        self.assertIn("sast.cpp.cwe-134.format-string", rule_set)
        self.assertIn("sast.cpp.cwe-676.unchecked-scanf", rule_set)

        # No regex duplicate for CWE-134 format string on the same line
        cwe134_findings = [f for f in report.findings if "CWE-134" in f.cwe]
        self.assertEqual(len(cwe134_findings), 1)
        self.assertEqual(cwe134_findings[0].rule_id, "sast.cpp.cwe-134.format-string")

        # Verify SARIF 2.1.0 codeFlows are populated for multi-line taint/lifetime findings
        sarif = json.loads(format_sarif(report))
        results_by_rule = {r["ruleId"]: r for r in sarif["runs"][0]["results"]}
        for multi_step_rule in (
            "sast.cpp.cwe-190.int-overflow-alloc",
            "sast.cpp.cwe-416.use-after-free",
            "sast.cpp.cwe-415.double-free",
            "sast.cpp.cwe-404.resource-leak",
        ):
            res = results_by_rule[multi_step_rule]
            self.assertIn("codeFlows", res, f"Missing SARIF codeFlows for {multi_step_rule}")
            locs = res["codeFlows"][0]["threadFlows"][0]["locations"]
            self.assertGreaterEqual(len(locs), 2)

    def test_safe_cpp_fixture_produces_zero_false_positives(self) -> None:
        safe = FIXTURES_DIR / "safe_memory.cpp"
        report = run_scan(safe, selected_engines=["sast"])
        self.assertEqual(report.errors, [])
        self.assertEqual(
            report.findings,
            [],
            f"Expected 0 false positives on safe_memory.cpp, got: {[f.to_dict() for f in report.findings]}",
        )

    def test_struct_field_uaf_helper_double_free_strlen_memcpy_and_goto_leak(self) -> None:
        import tempfile

        bad_code = (
            "#include <stdio.h>\n"
            "#include <stdlib.h>\n"
            "#include <string.h>\n"
            "struct Holder { char *buf; };\n"
            "void release_helper(void *p) { free(p); }\n"
            "char struct_uaf_bad(struct Holder *h) {\n"
            "    free(h->buf);\n"
            "    return h->buf[0];\n"
            "}\n"
            "void helper_df_bad(void) {\n"
            "    char *p = (char *)malloc(32);\n"
            "    release_helper(p);\n"
            "    free(p);\n"
            "}\n"
            "void strlen_memcpy_bad(const char *src) {\n"
            "    char dst[32];\n"
            "    size_t n = strlen(src);\n"
            "    memcpy(dst, src, n);\n"
            "}\n"
            "int goto_leak_bad(const char *path, int fail) {\n"
            "    FILE *fp = fopen(path, \"r\");\n"
            "    if (!fp) return -1;\n"
            "    if (fail) goto out_err;\n"
            "    fclose(fp);\n"
            "    return 0;\n"
            "out_err:\n"
            "    return -2;\n"
            "}\n"
        )
        good_code = (
            "#include <stdio.h>\n"
            "#include <stdlib.h>\n"
            "#include <string.h>\n"
            "struct Holder { char *buf; };\n"
            "void struct_uaf_good(struct Holder *h) {\n"
            "    free(h->buf);\n"
            "    h->buf = NULL;\n"
            "}\n"
            "void strlen_memcpy_good(const char *src) {\n"
            "    char dst[32];\n"
            "    size_t n = strlen(src);\n"
            "    if (n >= sizeof(dst)) return;\n"
            "    memcpy(dst, src, n);\n"
            "}\n"
            "int goto_leak_good(const char *path, int fail) {\n"
            "    FILE *fp = fopen(path, \"r\");\n"
            "    if (!fp) return -1;\n"
            "    if (fail) goto cleanup;\n"
            "cleanup:\n"
            "    fclose(fp);\n"
            "    return 0;\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            bad_p = Path(tmp) / "bad_extra.cpp"
            good_p = Path(tmp) / "good_extra.cpp"
            bad_p.write_text(bad_code, encoding="utf-8")
            good_p.write_text(good_code, encoding="utf-8")

            bad_rep = run_scan(bad_p, selected_engines=["sast"])
            bad_rules = {f.rule_id for f in bad_rep.findings}
            self.assertIn("sast.cpp.cwe-416.use-after-free", bad_rules)
            self.assertIn("sast.cpp.cwe-415.double-free", bad_rules)
            self.assertIn("sast.cpp.cwe-787.buffer-overflow", bad_rules)
            self.assertIn("sast.cpp.cwe-404.resource-leak", bad_rules)

            good_rep = run_scan(good_p, selected_engines=["sast"])
            self.assertEqual(good_rep.findings, [], [f.to_dict() for f in good_rep.findings])


if __name__ == "__main__":
    unittest.main()
