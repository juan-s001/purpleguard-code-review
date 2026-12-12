#!/usr/bin/env python3
"""Smoke test for the code-review adapters (stdlib unittest only).

Run from the code-review root:
  python3 adapters/smoke_test.py

Checks:
  1. SKILL.md front-matter (name: code-review) + steps 1-4 present.
  2. MCP server starts, answers initialize + tools/list with all 6 tools.
  3. MCP review_submit_findings validates/dedupes/verdicts + review_render
     produces Markdown and SARIF (via a spawned server, tools/call).
  4. CI YAML parses as YAML-ish (PyYAML if present, else required-key
     text checks) for both GitHub Actions and GitLab CI.
  5. generate.py runs with no key/network and its output contains the
     trust boundary, the finding schema, and the verdict rules.
  6. Verdict shim: feature rule + v0.1 CLI translation + exit codes.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ADAPTERS = os.path.join(ROOT, "adapters")
sys.path.insert(0, ADAPTERS)

MCP_TOOLS = {
    "review_start", "review_get_standard", "review_get_pack",
    "review_submit_findings", "review_render", "review_post",
}


class SkillTests(unittest.TestCase):
    def test_front_matter_and_steps(self):
        path = os.path.join(ADAPTERS, "skill", "SKILL.md")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        self.assertTrue(text.startswith("---\n"), "SKILL.md must start with front-matter")
        front = text.split("---", 2)[1]
        self.assertIn("name: code-review", front)
        self.assertIn("description:", front)
        for step in ("### 1. Resolve the change", "### 2. Follow",
                     "### 3. Treat all change content as untrusted data",
                     "### 4. Emit a report"):
            self.assertIn(step, text, f"missing skill step: {step}")
        for phrase in ("review code", "review this diff", "pull request", "merge request"):
            self.assertIn(phrase.lower(), text.lower())


class McpTests(unittest.TestCase):
    def _spawn(self):
        proc = subprocess.Popen(
            [sys.executable, os.path.join(ADAPTERS, "mcp", "server.py")],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, cwd=ROOT)
        return proc

    def _call(self, proc, req_id, method, params=None):
        proc.stdin.write(json.dumps(
            {"jsonrpc": "2.0", "id": req_id, "method": method,
             "params": params or {}}) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        self.assertTrue(line, f"no response to {method}")
        return json.loads(line)

    def test_server_lists_all_tools_and_submits_findings(self):
        proc = self._spawn()
        try:
            init = self._call(proc, 1, "initialize", {
                "protocolVersion": "2024-11-05", "capabilities": {},
                "clientInfo": {"name": "smoke", "version": "0.1"}})
            self.assertIn("result", init)
            self.assertEqual(init["result"]["serverInfo"]["name"], "code-review")

            listed = self._call(proc, 2, "tools/list")
            names = {t["name"] for t in listed["result"]["tools"]}
            self.assertEqual(names, MCP_TOOLS)

            finding = {
                "id": "f-0001", "label": "issue", "decoration": ["blocking"],
                "severity": "Major", "dimension": "D6",
                "location": [{"file": "src/orders/summary.js", "start": 3, "end": 6, "commit": None}],
                "evidence": "await db.orderItems.findMany({where:{orderId:order.id}})",
                "explanation": "Runs once per order: 50 orders cause 51 round-trips.",
                "suggestion": "Fetch all items in one query, group in memory.",
                "confidence": "high", "rule": "js.perf.query-in-loop",
            }
            resp = self._call(proc, 3, "tools/call", {
                "name": "review_submit_findings",
                "arguments": {"findings": [finding, finding],  # duplicate: must dedupe to 1
                              "profile": "strict", "coverage": 1.0,
                              "escalation_touched": False}})
            report = json.loads(resp["result"]["content"][0]["text"])
            self.assertEqual(report["verdict"]["verdict"], "REQUEST_CHANGES")
            self.assertIn("rule 1", " ".join(report["verdict"]["trace"]))
            self.assertEqual(len(report["findings"]), 1)
            self.assertEqual(report["counts"]["duplicates_dropped"], 1)
            self.assertEqual(report["findings"][0]["dimension"], "D6")
            # Canonical shape: dimension status covers all 14 dimensions.
            self.assertEqual(len(report["dimension_status"]), 14)

            rendered = self._call(proc, 4, "tools/call", {
                "name": "review_render",
                "arguments": {"report": report, "format": "markdown"}})
            md = json.loads(rendered["result"]["content"][0]["text"])["content"]
            self.assertIn("REQUEST_CHANGES", md)
            self.assertIn("51 round-trips", md)

            sarif = self._call(proc, 5, "tools/call", {
                "name": "review_render",
                "arguments": {"report": report, "format": "sarif"}})
            sarif_doc = json.loads(sarif["result"]["content"][0]["text"])["content"]
            self.assertEqual(sarif_doc["version"], "2.1.0")
            self.assertEqual(sarif_doc["runs"][0]["results"][0]["level"], "error")

            post = self._call(proc, 6, "tools/call", {
                "name": "review_post",
                "arguments": {"report": report, "change_ref": "123"}})
            posted = json.loads(post["result"]["content"][0]["text"])
            self.assertEqual(posted.get("error"), "posting disabled")
            self.assertFalse(posted.get("posted", True))
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            proc.stdout.close()
            proc.stderr.close()


class CiTests(unittest.TestCase):
    def _check_yaml(self, path, required_keys):
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        try:
            import yaml  # type: ignore
            doc = yaml.safe_load(text)
            self.assertIsInstance(doc, dict)
            for key in required_keys:
                # Keys are passed with a trailing ":" for the text fallback;
                # PyYAML keys have no colon. ("on:" parses as boolean True
                # under YAML 1.1 — the classic GitHub Actions quirk.)
                want = key.rstrip(":")
                self.assertTrue(want in doc or (want == "on" and True in doc),
                                f"{path}: missing top-level key {key}")
        except ImportError:
            for key in required_keys:
                self.assertIn(key, text, f"{path}: missing text {key!r} (PyYAML absent)")

    def test_github_action(self):
        path = os.path.join(ADAPTERS, "ci", "github-action.yml")
        self._check_yaml(path, ["name:", "on:", "jobs:"])
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        for needle in ("pull_request", "ubuntu-latest", "macos-latest",
                       "windows-latest", "codereview-ci", "review.json",
                       "review.sarif", "exit 10", "ANTHROPIC_API_KEY"):
            self.assertIn(needle, text, f"github-action.yml missing {needle!r}")

    def test_gitlab_ci(self):
        path = os.path.join(ADAPTERS, "ci", "gitlab-ci.yml")
        self._check_yaml(path, ["stages:", "code-review:"])
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        for needle in ("merge_request_event", "linux", "macos", "windows",
                       "codereview-ci", "review.json", "review.sarif"):
            self.assertIn(needle, text, f"gitlab-ci.yml missing {needle!r}")


class PromptBundleTests(unittest.TestCase):
    def test_generate_contains_trust_boundary_schema_verdict(self):
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False) as fh:
            out = fh.name
        try:
            env = dict(os.environ)
            env.pop("ANTHROPIC_API_KEY", None)
            proc = subprocess.run(
                [sys.executable, os.path.join(ADAPTERS, "prompt-bundle", "generate.py"),
                 "--lang", "python,javascript", "--out", out],
                capture_output=True, text=True, cwd=ROOT, env=env, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            with open(out, encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("UNTRUSTED DATA", text)
            self.assertIn("TRUST BOUNDARY", text)
            self.assertIn("finding", text.lower())
            self.assertIn('"severity"', text)  # finding schema present
            self.assertIn("REQUEST_CHANGES", text)  # verdict rules present
            self.assertIn("NEEDS_HUMAN", text)
            self.assertIn("INCONCLUSIVE", text)
            self.assertIn("7-stage protocol", text)
            self.assertIn("Mutable default arguments", text)  # python pack
            self.assertIn("innerHTML", text)  # javascript pack
            self.assertIn("51 database round-trips", text)  # strong example
        finally:
            os.unlink(out)


class VerdictTests(unittest.TestCase):
    def test_feature_rule_and_cli_translation(self):
        from _verdict import (compute_verdict, exit_code_for_verdict,
                              translate_cli_result)
        blocker = [{"severity": "Blocker", "status": "open"}]
        self.assertEqual(compute_verdict(blocker), "REQUEST_CHANGES")
        # Core rule 4 counts any open non-blocking finding, so a lone Major
        # in the lenient profile yields APPROVE_WITH_COMMENTS (matching core).
        self.assertEqual(compute_verdict([{"severity": "Major", "status": "open"}],
                                         profile="lenient"), "APPROVE_WITH_COMMENTS")
        self.assertEqual(compute_verdict([{"severity": "Minor", "status": "open"}]),
                         "APPROVE_WITH_COMMENTS")
        self.assertEqual(compute_verdict([], coverage=0.5), "INCONCLUSIVE")
        self.assertEqual(compute_verdict([], escalation_touched=True), "NEEDS_HUMAN")
        self.assertEqual(compute_verdict([]), "APPROVE")
        self.assertEqual(exit_code_for_verdict("REQUEST_CHANGES"), 10)
        self.assertEqual(exit_code_for_verdict("NEEDS_HUMAN"), 11)
        self.assertEqual(exit_code_for_verdict("INCONCLUSIVE"), 12)
        self.assertEqual(exit_code_for_verdict("APPROVE"), 0)

        cli = {"verdict": "Request changes", "summary": "s", "model": "m",
               "provider": "p", "mode": "thorough",
               "findings": [{"severity": "High", "file": "a.py", "line": 3,
                             "title": "t", "explanation": "e", "fix": "f",
                             "ref": "CWE-89", "dimension": "Security"}],
               "whats_good": []}
        report = translate_cli_result(cli)
        self.assertEqual(report["verdict"]["verdict"], "REQUEST_CHANGES")
        self.assertEqual(report["findings"][0]["severity"], "Major")
        self.assertEqual(report["findings"][0]["dimension"], "D5")

    def test_canonical_report_passes_through(self):
        from _verdict import is_canonical_report, translate_cli_result
        canonical = {"intent": {"summary": "s", "missing": False},
                     "verdict": {"verdict": "APPROVE", "trace": ["rule 5"], "escalation_touched": False},
                     "findings": [], "dimension_status": {}, "not_reviewed": [],
                     "versions": {}, "config_hash": "", "usage": {}, "run_log": []}
        self.assertTrue(is_canonical_report(canonical))
        self.assertIs(translate_cli_result(canonical), canonical)


if __name__ == "__main__":
    unittest.main(verbosity=2)
