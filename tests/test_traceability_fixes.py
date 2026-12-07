"""Traceability-fix tests (FR-3/FR-7/FR-10, LP-4/LP-5/LP-6, NFR-4..NFR-13).

These are the tests that close the TRACEABILITY.md partials: the CLI
and protocol paths must run the same verification gate and the same
incremental re-review, context must actually be fetched locally, pack
layers / framework scoping must be mechanical, and the NFRs must be
verified with evidence rather than asserted.
"""
import ast
import io
import json
import os
import re
import tempfile
import time
import unittest

from codereview.cli import _build_parser, _load_previous_findings
from codereview.config import load_review_config
from codereview.findings import make_finding
from codereview.inputs import CodeFile
from codereview.packs import (
    detect_frameworks, discover_packs, filter_framework_findings,
    pack_prompt_section, unmatched_language_notes,
)
from codereview.protocol import (
    context_coverage, coverage_for, filter_previous_findings,
    gather_context, run_review, verify_findings,
)
from codereview.render import render_json, render_markdown, render_sarif
from codereview.reviewer import Reviewer, build_review_prompt, parse_model_output
from codereview.verdict import compute_verdict

APP_PY = (
    "def compute_total(items):\n"
    "    total = 0\n"
    "    for item in items:\n"
    "        total += item.price\n"
    "    return total\n"
)


def _contract(severity="Minor", rule="core.test", file="app.py", line=4,
              evidence="total += item.price", status="open", dimension="D1"):
    return make_finding(
        label="issue" if severity in ("Blocker", "Major", "Minor") else "suggestion",
        decoration=["blocking"] if severity in ("Blocker", "Major") else ["non-blocking"],
        severity=severity, dimension=dimension,
        location=[{"file": file, "start": line, "end": line, "commit": None}],
        evidence=evidence, explanation="test explanation",
        suggestion="fix it", confidence="high", rule=rule,
        verified=True, status=status)


def _model_json(findings):
    """Canned model output: JSON block with verbatim evidence."""
    items = []
    for f in findings:
        items.append({
            "severity": {"Blocker": "Critical", "Major": "High", "Minor": "Medium",
                         "Nit": "Low", "Question": "Info"}.get(f.severity, "Medium"),
            "file": f.location[0]["file"],
            "line": f.location[0]["start"],
            "title": f.explanation,
            "explanation": f.explanation,
            "evidence": f.evidence,
            "fix": f.suggestion,
            "ref": f.rule,
            "dimension": {"D1": "Correctness", "D5": "Security"}.get(f.dimension, "Correctness"),
        })
    body = json.dumps({"verdict": "Approve with comments", "summary": "s",
                       "findings": items, "whats_good": []})
    return "## Summary\ns\n## Findings\n\n## Verdict\nApprove with comments\n```json\n" + body + "\n```\n"


class _EvidenceProvider:
    """Fake provider returning canned findings with verbatim evidence."""
    name = "fake"
    provider_name = "Fake (test)"
    model = "fake-1"

    def __init__(self, findings):
        self.findings = findings
        self.calls = 0
        self.seen_max_tokens = []

    def complete(self, prompt, system="", max_tokens=8192):
        self.calls += 1
        self.seen_max_tokens.append(max_tokens)
        return _model_json(self.findings)


class _CleanProvider(_EvidenceProvider):
    def __init__(self):
        super().__init__([])


class TestSharedGateParity(unittest.TestCase):
    """FR-7/FR-10: CLI (Reviewer) == protocol (run_review)."""

    def _files(self):
        return [CodeFile(path="app.py", language="Python", content=APP_PY)]

    def test_same_findings_in_same_verdict_out(self):
        good = _contract("Minor")
        invented = _contract("Major", evidence="call_xyz() does the thing",
                             line=2, dimension="D1")
        files = self._files()
        cli = Reviewer(_EvidenceProvider([good, invented])).review(
            files, description="Sum item prices.")
        proto = run_review(files, _EvidenceProvider([good, invented]),
                           description="Sum item prices.")
        # The invented-evidence Major is downgraded to a Question in both.
        self.assertEqual([f.severity for f in cli.contract_findings],
                         [f["severity"] for f in proto["findings"]])
        self.assertEqual([f.fingerprint for f in cli.contract_findings],
                         [f["fingerprint"] for f in proto["findings"]])
        self.assertEqual(cli.verdict_code, proto["verdict"]["verdict"])
        self.assertEqual(cli.verdict_code, "APPROVE_WITH_COMMENTS")

    def test_previous_resolved_never_repeated_both_paths(self):
        first = _contract("Minor")
        second = _contract("Minor", evidence="return total",
                           line=5, status="open")
        files = self._files()
        prev = [dict(first.to_dict(), status="resolved"),
                dict(second.to_dict(), status="open")]
        from codereview.findings import Finding
        prev_findings = [Finding.from_dict(p) for p in prev]
        provider = _EvidenceProvider([first, second])
        cli = Reviewer(provider).review(files, description="Sum item prices.",
                                        previous_findings=prev_findings)
        proto = run_review(files, _EvidenceProvider([first, second]),
                           description="Sum item prices.",
                           previous_findings=prev_findings)
        self.assertNotIn(first.fingerprint,
                         [f.fingerprint for f in cli.contract_findings])
        self.assertIn(second.fingerprint,
                      [f.fingerprint for f in cli.contract_findings])
        self.assertNotIn(first.fingerprint,
                         [f["fingerprint"] for f in proto["findings"]])
        self.assertIn(second.fingerprint,
                      [f["fingerprint"] for f in proto["findings"]])

    def test_fingerprints_stable_across_runs(self):
        files = self._files()
        a = Reviewer(_EvidenceProvider([_contract("Minor")])).review(
            files, description="Sum item prices.")
        b = run_review(files, _EvidenceProvider([_contract("Minor")]),
                       description="Sum item prices.")
        self.assertEqual([f.fingerprint for f in a.contract_findings],
                         [f["fingerprint"] for f in b["findings"]])

    def test_cited_line_past_eof_downgraded_both_paths(self):
        bad_line = _contract("Major", line=999, evidence="total += item.price")
        files = self._files()
        cli = Reviewer(_EvidenceProvider([bad_line])).review(
            files, description="Sum item prices.")
        proto = run_review(files, _EvidenceProvider([bad_line]),
                           description="Sum item prices.")
        self.assertEqual(cli.contract_findings[0].severity, "Question")
        self.assertEqual(proto["findings"][0]["severity"], "Question")
        self.assertEqual(cli.verdict_code, proto["verdict"]["verdict"])

    def test_filter_previous_findings_unit(self):
        from codereview.findings import Finding
        prev = Finding.from_dict(dict(_contract("Minor").to_dict(),
                                      status="resolved"))
        self.assertEqual(filter_previous_findings([_contract("Minor")], [prev]), [])
        prev = Finding.from_dict(dict(_contract("Minor").to_dict(),
                                      status="overridden"))
        self.assertEqual(filter_previous_findings([_contract("Minor")], [prev]), [])
        self.assertEqual(len(filter_previous_findings(
            [_contract("Minor")], [Finding.from_dict(_contract("Minor").to_dict())])), 1)


class TestGatherContext(unittest.TestCase):
    """FR-3: the local runner fetches callers/callees/tests."""

    def test_fetch_callers_callees_and_tests(self):
        with tempfile.TemporaryDirectory() as root:
            app = os.path.join(root, "app.py")
            with open(app, "w") as fh:
                fh.write("def get_user(uid):\n    return db.fetch(uid)\n")
            with open(os.path.join(root, "callers.py"), "w") as fh:
                fh.write("from app import get_user\n\ndef show(uid):\n    return get_user(uid)\n")
            with open(os.path.join(root, "test_app.py"), "w") as fh:
                fh.write("from app import get_user\n\ndef test_get_user():\n    assert get_user(1)\n")
            with open(app, encoding="utf-8") as fh:
                app_text = fh.read()
            files = [CodeFile(path=app, language="Python",
                              content=app_text)]
            ctx = gather_context(files, load_review_config(repo_root=root),
                                 root=root)
            self.assertEqual(ctx["gaps"], [])
            self.assertIn("callers.py", " ".join(ctx["gathered"]))
            self.assertIn("test_app.py", " ".join(ctx["gathered"]))
            self.assertEqual(ctx["coverage"], 1.0)

    def test_unfetchable_local_import_is_a_gap(self):
        with tempfile.TemporaryDirectory() as root:
            app = os.path.join(root, "app.py")
            content = ("from .missing_helper import thing\n\n"
                       "def use_it(x):\n    return thing(x)\n")
            with open(app, "w") as fh:
                fh.write(content)
            files = [CodeFile(path=app, language="Python", content=content)]
            ctx = gather_context(files, None, root=root)
            self.assertTrue(any("missing_helper" in g for g in ctx["gaps"]),
                            ctx["gaps"])
            self.assertLess(ctx["coverage"], 1.0)

    def test_no_symbols_means_full_coverage(self):
        files = [CodeFile(path="a.py", language="Python", content="x = 1\n")]
        ctx = gather_context(files, None, root=None)
        self.assertEqual(ctx["coverage"], 1.0)
        self.assertEqual(ctx["gaps"], [])

    def test_no_root_ignores_prose_and_imported_names(self):
        # Dogfood Dec 4: the raw-text callee regex counted prose in
        # docstrings ("Read the report (data/report.txt)") as calls to
        # report(), and imported names (Guard, field) as missing
        # callees; coverage on a clean file was 0.67, below the 0.7
        # strict minimum, so a clean review went INCONCLUSIVE.
        content = (
            '"""Read the Q3 report (data/report.txt) and check the key\n'
            'file (data/secret.txt). A human has to approve it first."""\n'
            "from doorkeeper.guard import Guard\n"
            "from dataclasses import dataclass, field\n\n"
            "@dataclass\n"
            "class Config:\n"
            "    name: str = field(default='x')\n\n"
            "def run():\n"
            "    g = Guard()\n"
            "    helper()\n"
            "    return g.handle('k', 'read_file', {})\n"
        )
        files = [CodeFile(path="demo.py", language="Python", content=content)]
        ctx = gather_context(files, None, root=None)
        gaps = " ".join(ctx["gaps"])
        self.assertIn("helper()", gaps)
        for spurious in ("report()", "key()", "file()", "approve()", "Guard()", "field()"):
            self.assertNotIn(spurious, gaps, ctx["gaps"])

    def test_no_root_clean_file_is_full_coverage(self):
        content = (
            '"""Read the Q3 report (data/report.txt)."""\n'
            "from doorkeeper.guard import Guard\n\n"
            "def run():\n"
            "    g = Guard()\n"
            "    return g.handle('k', 'read_file', {})\n"
        )
        files = [CodeFile(path="demo.py", language="Python", content=content)]
        ctx = gather_context(files, None, root=None)
        self.assertEqual(ctx["gaps"], [])
        self.assertEqual(ctx["coverage"], 1.0)


class TestPackLayers(unittest.TestCase):
    """LP-5: builtin < org < repo; never silently weaken."""

    def _write_pack(self, base, pack_id, rules, version="1.0.0"):
        pack_dir = os.path.join(base, pack_id)
        os.makedirs(os.path.join(pack_dir, "rules"), exist_ok=True)
        rule_lines = []
        for rule_id, sev, dim, applies, justification in rules:
            fm = (f"---\nid: {rule_id}\ndimension: {dim}\n"
                  f"default_severity: {sev}\napplies_to: [{', '.join(applies)}]\n"
                  f"golden: []\n")
            if justification:
                fm += f"justification: {justification}\n"
            fm += "---\n\n## Intent\nTest rule.\n\n## Detect\nTest.\n\n## Bad\n```\nbad()\n```\n\n## Good\n```\ngood()\n```\n\n## Reviewer guidance\n- Test.\n"
            with open(os.path.join(pack_dir, "rules", f"{rule_id}.md"), "w") as fh:
                fh.write(fm)
            rule_lines.append(f"  - {rule_id}")
        with open(os.path.join(pack_dir, "pack.yaml"), "w") as fh:
            fh.write(f"id: {pack_id}\nversion: {version}\nextends: \"core >=1.0 <2.0\"\n"
                     f"detect:\n  globs: [\"**/*.py\"]\n  manifests: []\n"
                     f"tooling:\n  lint: \"ruff\"\n  format: \"ruff format\"\n  types: \"mypy\"\n  test: \"pytest\"\n  security: \"bandit\"\ningest:\n  sarif: []\nseverity_floor: {{}}\nframeworks: []\nrules:\n"
                     + "\n".join(rule_lines) + "\n")
        with open(os.path.join(pack_dir, "CHANGELOG.md"), "w") as fh:
            fh.write("## 1.0.0\n- Test pack.\n")
        return pack_dir

    def test_repo_pack_rule_loaded_and_in_prompt(self):
        with tempfile.TemporaryDirectory() as root:
            self._write_pack(os.path.join(root, ".codereview", "packs"), "acme",
                             [("acme.test.custom-rule", "Minor", "D3", [], "")])
            pack_set = discover_packs(repo_root=root)
            self.assertIn("acme.test.custom-rule", pack_set.rules)
            self.assertIn("repo", pack_set.layers_loaded)
            section = pack_prompt_section(
                pack_set, pack_set.match_packs_for_files(["app.py"]), [])
            self.assertIn("acme.test.custom-rule", section)

    def test_security_lowering_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            self._write_pack(os.path.join(root, ".codereview", "packs"), "python",
                             [("py.security.object-level-authz", "Minor", "D5", [], "")])
            pack_set = discover_packs(repo_root=root)
            self.assertEqual(pack_set.rules["py.security.object-level-authz"].severity,
                             "Blocker")
            self.assertTrue(any("rejected" in w and "py.security.object-level-authz" in w
                                for w in pack_set.warnings), pack_set.warnings)

    def test_justified_nonsecurity_lowering_allowed(self):
        with tempfile.TemporaryDirectory() as root:
            org = os.path.join(root, "org-packs")
            self._write_pack(org, "acme",
                             [("acme.style.line-length", "Minor", "D12", [], "")])
            repo = os.path.join(root, ".codereview", "packs")
            self._write_pack(repo, "acme",
                             [("acme.style.line-length", "Nit", "D12", [],
                               "CI enforces line length; review need not block on it.")])
            pack_set = discover_packs(repo_root=root, org_path=org)
            self.assertEqual(pack_set.rules["acme.style.line-length"].severity, "Nit")
            self.assertTrue(any("applied with justification" in w
                                for w in pack_set.warnings))

    def test_unjustified_lowering_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            org = os.path.join(root, "org-packs")
            self._write_pack(org, "acme",
                             [("acme.style.line-length", "Minor", "D12", [], "")])
            repo = os.path.join(root, ".codereview", "packs")
            self._write_pack(repo, "acme",
                             [("acme.style.line-length", "Nit", "D12", [], "")])
            pack_set = discover_packs(repo_root=root, org_path=org)
            self.assertEqual(pack_set.rules["acme.style.line-length"].severity, "Minor")
            self.assertTrue(any("rejected" in w and "justification" in w
                                for w in pack_set.warnings))

    def test_org_path_from_review_config(self):
        with tempfile.TemporaryDirectory() as root:
            org = os.path.join(root, "org-packs")
            self._write_pack(org, "acme",
                             [("acme.test.custom-rule", "Minor", "D3", [], "")])
            cfg_path = os.path.join(root, "cfg.yml")
            with open(cfg_path, "w") as fh:
                fh.write(f"org_packs_path: {org}\n")
            cfg = load_review_config(config_path=cfg_path)
            self.assertEqual(cfg.org_packs_path, org)
            pack_set = discover_packs(repo_root=root, org_path=cfg.org_packs_path)
            self.assertIn("acme.test.custom-rule", pack_set.rules)


class TestFrameworkScoping(unittest.TestCase):
    """LP-6: framework rules apply only where the framework is detected."""

    def test_django_rule_dropped_without_framework(self):
        finding = _contract("Blocker", rule="py.security.object-level-authz",
                            dimension="D5", file="app.py",
                            evidence="Invoice.query.filter_by(id=x).delete()")
        files = [CodeFile(path="app.py", language="Python",
                          content="def delete_invoice(x):\n    Invoice.query.filter_by(id=x).delete()\n")]
        kept, notes = filter_framework_findings([finding], [])
        self.assertEqual(kept, [])
        self.assertTrue(any("py.security.object-level-authz" in n for n in notes))

    def test_django_rule_kept_with_flask_detected(self):
        finding = _contract("Blocker", rule="py.security.object-level-authz",
                            dimension="D5", file="app.py",
                            evidence="Invoice.query.filter_by(id=x).delete()")
        files = [CodeFile(path="app.py", language="Python",
                          content="import flask\n\ndef delete_invoice(x):\n    Invoice.query.filter_by(id=x).delete()\n")]
        detected = detect_frameworks(files)
        self.assertIn("flask", detected)
        kept, _ = filter_framework_findings([finding], detected)
        self.assertEqual(len(kept), 1)

    def test_prompt_marks_undetected_framework_rules_not_applicable(self):
        pack_set = discover_packs()
        section = pack_prompt_section(
            pack_set, ["python"], [])
        self.assertIn("not applicable here (framework not detected)", section)
        self.assertIn("py.security.object-level-authz", section)
        section_flask = pack_prompt_section(
            pack_set, ["python"], ["flask"])
        self.assertIn("py.security.object-level-authz [Blocker]", section_flask)


class TestUnmatchedLanguage(unittest.TestCase):
    """LP-4: the CLI path names unmatched languages/files."""

    def test_zig_file_named_in_not_reviewed(self):
        files = [CodeFile(path="main.zig", language="unknown",
                          content="const std = @import(\"std\");\n\npub fn main() void {\n}\n")]
        result = Reviewer(_CleanProvider()).review(files, description="Zig hello.")
        self.assertTrue(any("no pack matched for *.zig" in n and "main.zig" in n
                            for n in result.not_reviewed), result.not_reviewed)
        self.assertEqual(result.verdict_code, "APPROVE")

    def test_unmatched_notes_helper(self):
        notes = unmatched_language_notes(
            [CodeFile(path="a.zig", language="unknown", content=""),
             CodeFile(path="b.py", language="Python", content="")])
        self.assertEqual(len(notes), 1)
        self.assertIn("*.zig", notes[0])
        self.assertIn("a.zig", notes[0])


class TestCoverageEscalationPrecedence(unittest.TestCase):
    """Item 6: rule 2 (INCONCLUSIVE) governs over rule 3 (NEEDS_HUMAN)
    when coverage is below the minimum — in BOTH paths."""

    def test_verdict_precedence_unit(self):
        v, _ = compute_verdict([], coverage=0.6, escalation_touched=True)
        self.assertEqual(v, "INCONCLUSIVE")
        v, _ = compute_verdict([], coverage=0.8, escalation_touched=True)
        self.assertEqual(v, "NEEDS_HUMAN")
        v, _ = compute_verdict([_contract("Blocker")], coverage=0.6,
                               escalation_touched=True)
        self.assertEqual(v, "REQUEST_CHANGES")  # rule 1 still wins

    def test_both_paths_agree_low_and_high_coverage(self):
        with tempfile.TemporaryDirectory() as root:
            auth_dir = os.path.join(root, "src", "auth")
            os.makedirs(auth_dir)
            # Low coverage: an unfetchable local import gaps items 2 and 4.
            low_path = os.path.join(auth_dir, "login.py")
            low_content = ("from .missing_helper import thing\n\n"
                           "def login(user):\n    return thing(user)\n")
            with open(low_path, "w") as fh:
                fh.write(low_content)
            low_files = [CodeFile(path=low_path, language="Python", content=low_content)]
            cli_low = Reviewer(_CleanProvider(), repo_root=root).review(
                low_files, description="Change the login handler.")
            proto_low = run_review(low_files, _CleanProvider(), repo_root=root,
                                   description="Change the login handler.")
            self.assertEqual(cli_low.verdict_code, "INCONCLUSIVE")
            self.assertEqual(proto_low["verdict"]["verdict"], "INCONCLUSIVE")
            # High coverage: same area, no gaps.
            high_content = "def login(user):\n    return user\n"
            with open(low_path, "w") as fh:
                fh.write(high_content)
            high_files = [CodeFile(path=low_path, language="Python", content=high_content)]
            cli_high = Reviewer(_CleanProvider(), repo_root=root).review(
                high_files, description="Change the login handler.")
            proto_high = run_review(high_files, _CleanProvider(), repo_root=root,
                                    description="Change the login handler.")
            self.assertEqual(cli_high.verdict_code, "NEEDS_HUMAN")
            self.assertEqual(proto_high["verdict"]["verdict"], "NEEDS_HUMAN")


class TestNFR(unittest.TestCase):
    """NFR-4..NFR-10, NFR-12, NFR-13 — verified with evidence."""

    def test_nfr4_egress_audit_only_configured_model_endpoints(self):
        """NFR-4: code leaves the environment only to the configured
        model endpoint. Static audit: every network call site in
        codereview/ must be a provider complete() to a known endpoint."""
        import pathlib
        repo = pathlib.Path(__file__).resolve().parent.parent
        allowed_hosts = {"api.anthropic.com",
                         "generativelanguage.googleapis.com"}
        offenders = []
        for path in sorted((repo / "codereview").rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func = node.func
                    name = ""
                    if isinstance(func, ast.Attribute):
                        name = func.attr
                    elif isinstance(func, ast.Name):
                        name = func.id
                    if name in ("urlopen", "request", "urlretrieve", "create_connection"):
                        offenders.append(f"{path}:{node.lineno}: {name}()")
        # The only urlopen sites are the three REST providers, each
        # posting to its own configured endpoint (verified by the
        # endpoint strings in the same files); boto3 bedrock-runtime
        # is the fourth egress point, also a configured model endpoint.
        self.assertEqual(len(offenders), 3, offenders)
        for host in allowed_hosts:
            hits = [p for p in (repo / "codereview" / "providers").glob("*.py")
                    if host in p.read_text(encoding="utf-8")]
            self.assertTrue(hits, f"no provider posts to {host}")
        ergo = (repo / "codereview" / "providers" / "ergo.py").read_text(encoding="utf-8")
        self.assertIn('boto3.client("bedrock-runtime"', ergo)
        # No other network libraries anywhere in the engine.
        for path in sorted((repo / "codereview").rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("import requests", text)
            self.assertNotIn("import socket", text)
            self.assertNotIn("import httpx", text)

    def test_nfr4_excluded_paths_never_sent(self):
        """NFR-4/IR-C4: excluded paths are never sent to the model."""
        seen = {}

        class _Capturing(_CleanProvider):
            def complete(self, prompt, system="", max_tokens=8192):
                seen["prompt"] = prompt + system
                return super().complete(prompt, system, max_tokens)

        import tempfile
        with tempfile.TemporaryDirectory() as root:
            cfg_path = os.path.join(root, "cfg.yml")
            with open(cfg_path, "w") as fh:
                fh.write("paths:\n  exclude:\n    - \"**/secrets.py\"\n")
            cfg = load_review_config(config_path=cfg_path)
            files = [CodeFile(path="secrets.py", language="Python",
                              content="API_KEY = 'live-secret-value'\n"),
                     CodeFile(path="app.py", language="Python", content="x = 1\n")]
            Reviewer(_Capturing(), config=cfg).review(files, description="t")
            self.assertNotIn("live-secret-value", seen.get("prompt", ""))

    def test_nfr5_repeat_mock_runs_agree(self):
        """NFR-5: same change + config + (mock) model -> same verdict."""
        files = [CodeFile(path="app.py", language="Python", content=APP_PY)]
        verdicts, fps = [], []
        for _ in range(3):
            r = Reviewer(_EvidenceProvider([_contract("Minor")])).review(
                files, description="Sum item prices.")
            verdicts.append(r.verdict_code)
            fps.append([f.fingerprint for f in r.contract_findings])
            p = run_review(files, _EvidenceProvider([_contract("Minor")]),
                           description="Sum item prices.")
            verdicts.append(p["verdict"]["verdict"])
            fps.append([f["fingerprint"] for f in p["findings"]])
        self.assertEqual(len(set(verdicts)), 1)
        self.assertEqual(len({tuple(f) for f in fps}), 1)

    def test_nfr6_latency_400_lines_mock(self):
        """NFR-6: first complete feedback for <=400 lines in <=5 min
        (mock mode — measures harness overhead; live-model latency
        depends on the model and is unmeasured here)."""
        lines = []
        for i in range(10):
            lines.append(f"def func_{i}():")
            for j in range(39):
                lines.append(f"    x_{j} = {j}")
        content = "\n".join(lines) + "\n"
        files = [CodeFile(path="big.py", language="Python", content=content)]
        self.assertEqual(files[0].line_count, 400)
        start = time.perf_counter()
        result = Reviewer(_CleanProvider()).review(files, description="400 lines.")
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 300)
        self.assertLess(elapsed, 60)
        self.assertIsNotNone(result.verdict_code)

    def test_nfr7_token_budget_enforced(self):
        """NFR-7: configurable token/time budget; truncation is explicit,
        usage is reported, budget never silently exceeded."""
        from codereview.inputs import truncate_for_prompt
        big = CodeFile(path="big.py", language="Python",
                       content="x = 1\n" * 100_000)
        kept, truncated = truncate_for_prompt([big])
        self.assertTrue(truncated)
        # The cap is on input chars; the "[truncated]" marker itself may
        # add a few chars on top of the 200k cap.
        self.assertLessEqual(sum(len(f.content) for f in kept), 200_000 + 20)
        self.assertTrue(any("[truncated]" in f.content for f in kept))
        provider = _EvidenceProvider([_contract("Minor")])
        Reviewer(provider, max_tokens=4096).review(
            [CodeFile(path="app.py", language="Python", content=APP_PY)],
            description="Sum item prices.")
        self.assertEqual(provider.seen_max_tokens, [4096])
        report = run_review(
            [CodeFile(path="app.py", language="Python", content=APP_PY)],
            _EvidenceProvider([_contract("Minor")]),
            description="Sum item prices.")
        self.assertIn("chunks", report["usage"])

    def test_nfr8_partial_results_survive_fault(self):
        """NFR-8: a failing chunk does not lose the other chunk's findings."""
        lines = []
        for i in range(5):
            lines.append(f"def func_{i}():")
            for j in range(99):
                lines.append(f"    x_{j} = {j}")
        content = "\n".join(lines) + "\n"
        files = [CodeFile(path="big.py", language="Python", content=content)]

        class _Flaky(_EvidenceProvider):
            def complete(self, prompt, system="", max_tokens=8192):
                self.calls += 1
                if self.calls >= 2:
                    raise RuntimeError("model blew up mid-run")
                return _model_json(self.findings)

        finding = _contract("Minor", file="big.py", evidence="x_0 = 0", line=2)
        report = run_review(files, _Flaky([finding]), description="Big change.")
        self.assertTrue(any(f["fingerprint"] == finding.fingerprint
                            for f in report["findings"]))
        self.assertTrue(any("provider error" in n for n in report["not_reviewed"]))
        self.assertEqual(report["verdict"]["verdict"], "APPROVE_WITH_COMMENTS")

    def test_nfr9_rule_change_without_code_release(self):
        """NFR-9: a rule is plain versioned data — change the pack data
        file and the effective rule changes, with no code touched."""
        with tempfile.TemporaryDirectory() as root:
            org = os.path.join(root, "org-packs")
            pack_dir = os.path.join(org, "acme")
            os.makedirs(os.path.join(pack_dir, "rules"), exist_ok=True)
            rule_path = os.path.join(pack_dir, "rules", "acme.test.rule.md")
            with open(rule_path, "w") as fh:
                fh.write("---\nid: acme.test.rule\ndimension: D3\n"
                         "default_severity: Minor\napplies_to: []\ngolden: []\n---\n")
            with open(os.path.join(pack_dir, "pack.yaml"), "w") as fh:
                fh.write("id: acme\nversion: 1.0.0\ndetect:\n  globs: [\"**/*.py\"]\n"
                         "  manifests: []\nframeworks: []\nrules:\n  - acme.test.rule\n")
            self.assertEqual(discover_packs(org_path=org).rules["acme.test.rule"].severity,
                             "Minor")
            with open(rule_path, "w") as fh:
                fh.write("---\nid: acme.test.rule\ndimension: D3\n"
                         "default_severity: Major\napplies_to: []\ngolden: []\n---\n")
            self.assertEqual(discover_packs(org_path=org).rules["acme.test.rule"].severity,
                             "Major")

    def test_nfr10_custom_rule_added_and_tested_quickly(self):
        """NFR-10: a custom rule is added and tested in under an hour
        (here: seconds, end to end, via a repo pack)."""
        start = time.perf_counter()
        with tempfile.TemporaryDirectory() as root:
            pack_dir = os.path.join(root, ".codereview", "packs", "acme", "rules")
            os.makedirs(pack_dir, exist_ok=True)
            with open(os.path.join(pack_dir, "acme.test.quick.md"), "w") as fh:
                fh.write("---\nid: acme.test.quick\ndimension: D3\n"
                         "default_severity: Minor\napplies_to: []\ngolden: []\n---\n"
                         "\n## Intent\nQuick custom rule.\n")
            with open(os.path.join(root, ".codereview", "packs", "acme", "pack.yaml"), "w") as fh:
                fh.write("id: acme\nversion: 1.0.0\ndetect:\n  globs: [\"**/*.py\"]\n"
                         "  manifests: []\nframeworks: []\nrules:\n  - acme.test.quick\n")
            pack_set = discover_packs(repo_root=root)
            self.assertIn("acme.test.quick", pack_set.rules)
            section = pack_prompt_section(
                pack_set, pack_set.match_packs_for_files(["app.py"]), [])
            self.assertIn("acme.test.quick", section)
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 3600)
        self.assertLess(elapsed, 60)

    def test_nfr12_output_legibility_plain_text(self):
        """NFR-12: output is plain text safe, renders in terminals and
        web UIs, readable without color."""
        from codereview.protocol import build_report, dimension_status_for
        findings = [_contract("Blocker", rule="py.security.object-level-authz",
                              dimension="D5")]
        v, trace = compute_verdict(findings)
        report = build_report(
            findings=findings, intent={"summary": "t", "missing": False},
            verdict=v, trace=trace, dimension_status=dimension_status_for(findings),
            not_reviewed=["no pack matched for *.zig — core standard only: main.zig"],
            versions={"codereview": "1.0.0", "standard": "1.0.0"},
            config_hash="abc", usage={})
        md, js, sarif = (render_markdown(report), render_json(report),
                         render_sarif(report))
        for out in (md, js, sarif):
            self.assertNotIn("\x1b", out)  # no ANSI color escapes
            self.assertTrue(out.strip())
        self.assertIn("# Code review — REQUEST_CHANGES", md)
        self.assertIn("## Findings", md)
        json.loads(js)
        json.loads(sarif)

    def test_nfr13_sources_cited(self):
        """NFR-13: the standard cites its sources (paraphrase, not copy).
        Passage-level originality is not machine-checkable; the
        checkable target — a source list present — is verified here."""
        import pathlib
        principles = (pathlib.Path(__file__).resolve().parent.parent
                      / "standard" / "principles.md").read_text(encoding="utf-8")
        self.assertIn("paraphrased from", principles)
        sources = re.findall(r"^Source: .+$", principles, re.MULTILINE)
        self.assertGreaterEqual(len(sources), 21)  # P1-P15 + A1-A6
        for name in ("Google", "GitLab", "IBM", "Atlassian", "Swarmia"):
            self.assertIn(name, principles)


class TestCliPreviousFlag(unittest.TestCase):
    """FR-10 CLI surface: --previous parses and loads a prior report."""

    def test_parser_accepts_previous(self):
        args = _build_parser().parse_args(
            ["review", "app.py", "--previous", "prev.json"])
        self.assertEqual(args.previous, "prev.json")

    def test_load_previous_findings_round_trip(self):
        finding = _contract("Minor")
        report = {"findings": [dict(finding.to_dict(), status="resolved")]}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(report, fh)
            path = fh.name
        try:
            loaded = _load_previous_findings(path)
        finally:
            os.unlink(path)
        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded[0].fingerprint, finding.fingerprint)
        self.assertEqual(loaded[0].status, "resolved")

    def test_load_previous_missing_file_is_empty(self):
        with io.StringIO() as buf:
            import contextlib
            with contextlib.redirect_stderr(buf):
                self.assertEqual(_load_previous_findings("/nonexistent/prev.json"), [])

    def test_prompt_contract_requires_verbatim_evidence(self):
        _, prompt = build_review_prompt(
            [CodeFile(path="app.py", language="Python", content=APP_PY)])
        self.assertIn("evidence", prompt)
        self.assertIn("verbatim", prompt)


if __name__ == "__main__":
    unittest.main()
