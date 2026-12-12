"""Phase 3 CI tests: gitlab-sast reporter, ci-comment idempotent planner, and turnkey templates."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from purpleguard.ci_comment import (
    extract_marker_fingerprint,
    format_inline_comment,
    plan_comment_actions,
    publish_ci_comments,
)
from purpleguard.cli import main as pg_cli
from purpleguard.engines.registry import run_scan
from purpleguard.gate import EXIT_PASS, EXIT_POLICY_VIOLATION
from purpleguard.reporters import format_gitlab_sast

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestPhase3CIGateAndReporters(unittest.TestCase):
    def test_gitlab_sast_v15_schema_and_cli_flag(self) -> None:
        vuln_cpp = REPO_ROOT / "tests" / "fixtures" / "cpp" / "vulnerable_memory.cpp"
        report = run_scan(vuln_cpp, selected_engines=["sast"])
        gl = json.loads(format_gitlab_sast(report))

        self.assertEqual(gl["version"], "15.0.7")
        self.assertEqual(gl["scan"]["type"], "sast")
        self.assertEqual(gl["scan"]["status"], "success")
        self.assertGreaterEqual(len(gl["vulnerabilities"]), 5)

        first = gl["vulnerabilities"][0]
        self.assertIn("id", first)
        self.assertIn("severity", first)
        self.assertIn(first["severity"], {"Critical", "High", "Medium", "Low", "Info"})
        self.assertIn("file", first["location"])
        self.assertIn("start_line", first["location"])
        self.assertTrue(any(ident["type"] == "cwe" for ident in first["identifiers"]))

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "gl-sast-report.json"
            rc = pg_cli(["scan", str(vuln_cpp), "--engines", "sast", "--format", "gitlab-sast", "-o", str(out)])
            self.assertEqual(rc, EXIT_POLICY_VIOLATION)
            self.assertTrue(out.is_file())
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["version"], "15.0.7")

    def test_ci_comment_idempotent_create_keep_resolve_and_dry_run(self) -> None:
        f_new = {
            "fingerprint": "sha256:aaa111",
            "severity": "critical",
            "risk_score": 9.5,
            "status": "confirmed",
            "title": "Use-After-Free of pointer 'ptr'",
            "rule_id": "sast.cpp.cwe-416.use-after-free",
            "cwe": ["CWE-416"],
            "engines": ["sast"],
            "baseline_state": "new",
            "location": {"path": "src/mem.cpp", "start_line": 28},
            "evidence": [
                {
                    "engine": "sast",
                    "summary": "Pointer freed at line 27 is dereferenced at line 28.",
                    "trace": [
                        {"path": "src/mem.cpp", "line": 26, "message": "Allocated"},
                        {"path": "src/mem.cpp", "line": 27, "message": "Freed"},
                        {"path": "src/mem.cpp", "line": 28, "message": "Dereferenced"},
                    ],
                }
            ],
            "remediation": {"summary": "Set ptr = nullptr after free.", "rotate_first": False},
        }
        f_existing = {
            "fingerprint": "sha256:bbb222",
            "severity": "high",
            "risk_score": 7.2,
            "status": "open",
            "title": "Existing issue",
            "rule_id": "sast.cpp.cwe-134.format-string",
            "cwe": ["CWE-134"],
            "engines": ["sast"],
            "baseline_state": "new",
            "location": {"path": "src/log.c", "start_line": 10},
            "evidence": [],
            "remediation": {"summary": "Use %s.", "rotate_first": False},
        }

        body = format_inline_comment(f_new)
        self.assertEqual(extract_marker_fingerprint(body), "sha256:aaa111")
        self.assertIn("`src/mem.cpp:26` → `src/mem.cpp:27` → `src/mem.cpp:28`", body)

        existing_threads = [
            {"id": "th-keep", "body": "<!-- purpleguard:fingerprint=sha256:bbb222 -->\nold", "resolved": False},
            {"id": "th-fixed", "body": "<!-- purpleguard:fingerprint=sha256:ccc333 -->\nfixed", "resolved": False},
        ]
        plan = plan_comment_actions([f_new, f_existing], existing_threads)
        self.assertEqual([x["fingerprint"] for x in plan["create"]], ["sha256:aaa111"])
        self.assertEqual([x["fingerprint"] for x in plan["keep"]], ["sha256:bbb222"])
        self.assertEqual([x["fingerprint"] for x in plan["resolve"]], ["sha256:ccc333"])

        with tempfile.TemporaryDirectory() as tmp:
            rep = Path(tmp) / "report.json"
            rep.write_text(json.dumps({"findings": [f_new]}), encoding="utf-8")
            res = publish_ci_comments(report_path=rep, platform="gitlab", dry_run=True)
            self.assertTrue(res["dry_run"])
            self.assertEqual(res["summary"]["create"], 1)

            rc = pg_cli(["ci-comment", "--report", str(rep), "--platform", "github", "--dry-run"])
            self.assertEqual(rc, EXIT_PASS)

            # Verify standalone adapter script works without pip install
            adapter = REPO_ROOT / "adapters" / "ci" / "post_mr_findings.py"
            proc = subprocess.run(
                [sys.executable, str(adapter), "--report", str(rep), "--platform", "gitlab", "--dry-run"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, EXIT_PASS, proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["summary"]["create"], 1)

    def test_turnkey_ci_templates_exist_and_reference_deterministic_gate(self) -> None:
        gl_tpl = REPO_ROOT / "templates" / "gitlab" / "purpleguard-sast.gitlab-ci.yml"
        gh_action = REPO_ROOT / "action.yml"
        gh_wf = REPO_ROOT / ".github" / "workflows" / "purpleguard-ci.yml"

        self.assertTrue(gl_tpl.is_file())
        self.assertTrue(gh_action.is_file())
        self.assertTrue(gh_wf.is_file())

        gl_text = gl_tpl.read_text(encoding="utf-8")
        self.assertIn("artifacts:", gl_text)
        self.assertIn("gl-sast-report.json", gl_text)
        self.assertIn("merge_request_event", gl_text)

        act_text = gh_action.read_text(encoding="utf-8")
        self.assertIn("github/codeql-action/upload-sarif@v3", act_text)

        wf_text = gh_wf.read_text(encoding="utf-8")
        self.assertIn("eval_cpp.py", wf_text)
        self.assertIn("unittest discover", wf_text)


if __name__ == "__main__":
    unittest.main()
