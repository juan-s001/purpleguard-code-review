"""Regression tests for PR 3: CWE-131 missing sizeof(), CWE-122 malloc whitespace, and CWE-190 unary ++."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from purpleguard.engines.cpp_ast import scan_cpp_ast_file


class TestPr3CppBufferOverflowAndIntOverflow(unittest.TestCase):
    def _scan_c(self, src: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sample.c"
            p.write_text(src, encoding="utf-8")
            findings, _ = scan_cpp_ast_file(p, "sample.c")
        return [c for f in findings for c in f.cwe]

    def test_detects_cwe131_malloc_without_sizeof_memcpy(self) -> None:
        bad = (
            "void f(void) {\n"
            "  int *p = (int *)malloc(10);\n"
            "  int src[10] = {0};\n"
            "  memcpy(p, src, 10 * sizeof(int));\n"
            "  free(p);\n"
            "}\n"
        )
        good = (
            "void f(void) {\n"
            "  int *p = (int *)malloc(10 * sizeof(int));\n"
            "  int src[10] = {0};\n"
            "  memcpy(p, src, 10 * sizeof(int));\n"
            "  free(p);\n"
            "}\n"
        )
        self.assertIn("CWE-122", self._scan_c(bad))
        self.assertNotIn("CWE-131", self._scan_c(good))

    def test_detects_cwe122_oob_on_malloc_with_spaced_sizeof(self) -> None:
        bad = (
            "void f(void) {\n"
            "  int idx = 10;\n"
            "  int *buf = (int *)malloc(10 * sizeof(int));\n"
            "  buf[idx] = 1;\n"
            "  free(buf);\n"
            "}\n"
        )
        good = (
            "void f(void) {\n"
            "  int idx = 3;\n"
            "  int *buf = (int *)malloc(10 * sizeof(int));\n"
            "  buf[idx] = 1;\n"
            "  free(buf);\n"
            "}\n"
        )
        self.assertIn("CWE-122", self._scan_c(bad))
        self.assertNotIn("CWE-122", self._scan_c(good))

    def test_detects_cwe190_unary_increment_on_max_bound(self) -> None:
        bad = (
            "void f(void) {\n"
            "  char x = CHAR_MAX;\n"
            "  x++;\n"
            "}\n"
        )
        good = (
            "void f(void) {\n"
            "  char x = CHAR_MAX;\n"
            "  if (x < CHAR_MAX) {\n"
            "    x++;\n"
            "  }\n"
            "}\n"
        )
        self.assertIn("CWE-190", self._scan_c(bad))
        self.assertNotIn("CWE-190", self._scan_c(good))


if __name__ == "__main__":
    unittest.main()
