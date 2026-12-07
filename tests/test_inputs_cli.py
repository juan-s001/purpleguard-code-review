"""Input loading + CLI behaviour (help, missing-key error, dry-run)."""
import os
import tempfile
import unittest

from codereview.cli import main
from codereview.inputs import load_directory, load_file


class TestInputs(unittest.TestCase):
    def test_load_file_and_detect_language(self):
        path = os.path.join(os.path.dirname(__file__), "fixtures", "vulnerable_sample.py")
        cf = load_file(path)
        self.assertEqual(cf.language, "Python")
        self.assertEqual(cf.line_count, 17)

    def test_load_directory_ignores_venv_and_git(self):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, ".venv"))
            os.makedirs(os.path.join(root, ".git"))
            for sub, name, text in (("", "a.py", "x = 1\n"), (".venv", "b.py", "y = 2\n"), (".git", "c.py", "z = 3\n")):
                with open(os.path.join(root, sub, name), "w") as fh:
                    fh.write(text)
            files = load_directory(root)
        self.assertEqual([f.path.rsplit("/", 1)[-1] for f in files], ["a.py"])

    def test_load_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            load_file("/nonexistent/nope.py")


class TestCLI(unittest.TestCase):
    def test_help_exits_zero(self):
        with self.assertRaises(SystemExit) as ctx:
            main(["review", "--help"])
        self.assertEqual(ctx.exception.code, 0)

    def test_missing_key_is_graceful_error_not_traceback(self):
        # No ANTHROPIC_API_KEY set here; review must exit 1 (tool error)
        # with a clear message.
        env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"}
        with unittest.mock.patch.dict(os.environ, env, clear=True):
            rc = main(["review", "tests/fixtures/vulnerable_sample.py", "--model", "claude"])
        self.assertEqual(rc, 1)

    def test_dry_run_needs_no_key_and_prints_prompt(self):
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            rc = main(["review", "tests/fixtures/vulnerable_sample.py",
                       "--model", "claude", "--dry-run"])
        self.assertEqual(rc, 0)

    def test_list_models_exits_zero(self):
        self.assertEqual(main(["list-models"]), 0)

    def test_self_check_accepts_multiple_targets(self):
        with tempfile.TemporaryDirectory() as root:
            p1 = os.path.join(root, "a.py")
            p2 = os.path.join(root, "b.py")
            with open(p1, "w") as fh:
                fh.write("x = 1\n")
            with open(p2, "w") as fh:
                fh.write("print('debug leftover')\n")
            rc = main(["self-check", p1, p2, "--description", "Valid multi-file change description."])
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
