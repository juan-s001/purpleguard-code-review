"""Guardrail test tracking PurpleGuard's own `per_file_ignores` exemptions.

Prevents self-scan exemptions in `purpleguard.toml` from growing quietly.
If you intentionally add or remove an exemption, update EXPECTED_IGNORES
in the same commit and justify the change in code review.
"""

from __future__ import annotations

from pathlib import Path
import unittest

from purpleguard.config import load_config
from purpleguard.engines.iac import _CFN_LINE_RULES, _K8S_LINE_RULES
from purpleguard.engines.sast import _PythonSASTVisitor

REPO_ROOT = Path(__file__).resolve().parent.parent

EXPECTED_IGNORES: dict[str, set[str]] = {
    "tests/fixtures/**": {"*"},
    "tests/test_core_engine.py": {
        "secrets.private-key",
        "secrets.generic-assignment",
        "secrets.jwt-token",
    },
    "tests/test_traceability_fixes.py": {
        "secrets.generic-assignment",
        "sast.cwe-022.path-traversal",
    },
    "tests/test_inputs_cli.py": {"sast.cwe-022.path-traversal"},
    "codereview/config.py": {"sast.cwe-022.path-traversal"},
    "codereview/protocol.py": {"sast.cwe-022.path-traversal"},
    "adapters/mcp/server.py": {"sast.cwe-022.path-traversal"},
    "codereview/providers/**": {"sast.cwe-918.ssrf"},
}


class TestPerFileIgnoresAudit(unittest.TestCase):
    def test_per_file_ignores_exact_paths_and_count(self) -> None:
        cfg = load_config(REPO_ROOT / "purpleguard.toml")
        actual = cfg.sast.per_file_ignores
        self.assertEqual(
            actual,
            EXPECTED_IGNORES,
            "purpleguard.toml [sast.per_file_ignores] changed — review exemptions carefully and update EXPECTED_IGNORES.",
        )
        self.assertEqual(len(actual), 8)
        self.assertEqual(sum(len(rules) for rules in actual.values()), 11)

    def test_table_driven_rule_registries_have_unique_ids(self) -> None:
        k8s_ids = [r.rule_id for r in _K8S_LINE_RULES]
        cfn_ids = [r.rule_id for r in _CFN_LINE_RULES]
        self.assertEqual(len(k8s_ids), len(set(k8s_ids)))
        self.assertEqual(len(cfn_ids), len(set(cfn_ids)))
        self.assertTrue(all(rid.startswith("iac.k8s.") for rid in k8s_ids))
        self.assertTrue(all(rid.startswith("iac.cfn.") for rid in cfn_ids))
        self.assertGreaterEqual(len(_PythonSASTVisitor._CALL_RULES), 14)


if __name__ == "__main__":
    unittest.main()
