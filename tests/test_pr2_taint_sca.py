"""Regression tests for PR 2: file-scoped taint summaries, subprocess argv[0] taint, and SCA manifest warnings."""

from __future__ import annotations

import ast
from pathlib import Path
import tempfile
import unittest

from purpleguard.engines.registry import ScanContext
from purpleguard.engines.sca import SCAEngine, _parse_requirements_txt, collect_manifest_warnings
from purpleguard.engines.taint import analyze_interprocedural_taint


class TestPr2TaintAndSCA(unittest.TestCase):
    def test_taint_same_name_functions_do_not_collide_across_files(self) -> None:
        a_src = (
            "import os\n"
            "def run_helper(cmd):\n"
            "    os.system(cmd)\n"
            "def handler_a(request):\n"
            "    val = request.args.get('c')\n"
            "    run_helper(val)\n"
        )
        b_src = (
            "def run_helper(cmd):\n"
            "    return len(cmd)\n"
            "def handler_b(request):\n"
            "    val = request.args.get('c')\n"
            "    run_helper(val)\n"
        )
        modules = [
            ("a.py", ast.parse(a_src), a_src.splitlines()),
            ("b.py", ast.parse(b_src), b_src.splitlines()),
        ]
        findings = analyze_interprocedural_taint(modules)
        paths = [f.location.path for f in findings]
        self.assertIn("a.py", paths)
        self.assertNotIn("b.py", paths)

    def test_taint_flags_subprocess_list_tainted_executable_only(self) -> None:
        bad_src = (
            "import subprocess\n"
            "def exec_cmd(cmd):\n"
            "    subprocess.run([cmd, '--version'], shell=False)\n"
            "def endpoint(request):\n"
            "    user_cmd = request.args.get('cmd')\n"
            "    exec_cmd(user_cmd)\n"
        )
        safe_src = (
            "import subprocess\n"
            "def echo_arg(arg):\n"
            "    subprocess.run(['echo', arg], shell=False)\n"
            "def endpoint(request):\n"
            "    user_arg = request.args.get('arg')\n"
            "    echo_arg(user_arg)\n"
        )
        bad_findings = analyze_interprocedural_taint([("bad.py", ast.parse(bad_src), bad_src.splitlines())])
        safe_findings = analyze_interprocedural_taint([("safe.py", ast.parse(safe_src), safe_src.splitlines())])
        self.assertTrue(any("CWE-78" in f.cwe for f in bad_findings))
        self.assertEqual(safe_findings, [])

    def test_requirements_parses_lt_le_ne_and_warns_on_unpinned_and_bad_locks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            req = root / "requirements.txt"
            req.write_text("pkg-a<=2.0.0\npkg-b<3.0.0\npkg-c!=1.5.0\nbare-pkg\n", encoding="utf-8")
            gomod = root / "go.mod"
            gomod.write_text("module example.com/m\nreplace example.com/x => ./x\n", encoding="utf-8")
            plock = root / "package-lock.json"
            plock.write_text("{not valid json", encoding="utf-8")

            comps = _parse_requirements_txt(req, "requirements.txt")
            self.assertEqual([c.name for c in comps], ["pkg-a", "pkg-b", "pkg-c"])

            warns = collect_manifest_warnings(root, [req, gomod, plock])
            joined = "\n".join(warns)
            self.assertIn("Unpinned dependency 'bare-pkg'", joined)
            self.assertIn("Skipped Go replace directive", joined)
            self.assertIn("Could not parse package-lock.json as JSON", joined)

            res = SCAEngine().run(ScanContext(target=root, files=[req, gomod, plock]))
            self.assertIn("Unpinned dependency 'bare-pkg'", "\n".join(res.notes))


if __name__ == "__main__":
    unittest.main()
