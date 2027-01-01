"""Tests for --exclude-tests file discovery and scan filtering."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from purpleguard.discovery import discover_files, is_test_path


class TestExcludeTests(unittest.TestCase):
    def test_is_test_path(self) -> None:
        self.assertTrue(is_test_path("tests/test_app.py"))
        self.assertTrue(is_test_path("pkg/test/fixtures/sample.py"))
        self.assertTrue(is_test_path("src/app_test.py"))
        self.assertTrue(is_test_path("src/app.test.ts"))
        self.assertTrue(is_test_path("src/handler_test.go"))
        self.assertFalse(is_test_path("src/app.py"))
        self.assertFalse(is_test_path("purpleguard/engines/sast.py"))

    def test_discover_files_exclude_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            src_f = root / "src" / "app.py"
            test_f = root / "tests" / "test_app.py"
            src_f.write_text("x = 1\n", encoding="utf-8")
            test_f.write_text("x = 2\n", encoding="utf-8")

            all_files = {p.name for p in discover_files(root)}
            self.assertEqual(all_files, {"app.py", "test_app.py"})

            prod_files = {p.name for p in discover_files(root, exclude_tests=True)}
            self.assertEqual(prod_files, {"app.py"})


if __name__ == "__main__":
    unittest.main()
