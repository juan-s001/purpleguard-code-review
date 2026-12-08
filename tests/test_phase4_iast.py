"""Phase 4 tests: IAST runtime sensor, production refusal interlock, and SAST+IAST correlation."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import pickle
import tempfile
import unittest

from purpleguard.cli import main as pg_cli
from purpleguard.engines.iast import IASTSession
from purpleguard.engines.registry import run_scan
from purpleguard.gate import EXIT_CONFIG_OR_GUARDRAIL_ERROR
from purpleguard.guardrails import GuardrailViolation
from purpleguard.models import FindingStatus


class TestPhase4IAST(unittest.TestCase):
    def test_iast_session_blocks_production_and_missing_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(GuardrailViolation):
                with IASTSession(target_root=root, env={}, opt_in=False):
                    pass

            with self.assertRaises(GuardrailViolation):
                with IASTSession(target_root=root, env={"NODE_ENV": "production"}, opt_in=True):
                    pass

            with self.assertRaises(GuardrailViolation):
                with IASTSession(target_root=root, env={"ENV": "prod"}, opt_in=True):
                    pass

    def test_iast_runtime_sensor_captures_events_and_correlates_with_sast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_py = root / "app.py"
            app_py.write_text(
                "import pickle\n"
                "def load_blob(blob):\n"
                "    return pickle.loads(blob)\n"
                "def run_dynamic(code):\n"
                "    return eval(code)\n",
                encoding="utf-8",
            )

            # Dynamically load app.py and execute its functions inside IASTSession (test-only!)
            spec = importlib.util.spec_from_file_location("iast_test_app", app_py)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)

            payload = pickle.dumps({"ok": True})
            obs_file = root / ".purpleguard-iast.json"

            with IASTSession(target_root=root, env={"ENV": "test"}, opt_in=True) as session:
                mod.load_blob(payload)
                mod.run_dynamic("1 + 2")
                session.record_sql("SELECT * FROM users WHERE name = 'admin' OR 1=1")
            session.save(obs_file)

            obs_rules = {o.rule_id for o in session.observations}
            self.assertIn("iast.cwe-094.code-injection", obs_rules)
            # Run unified scan with SAST + IAST -> dynamic code execution correlates into CONFIRMED!
            report = run_scan(
                root,
                selected_engines=["sast", "iast"],
                iast_enabled=True,
                iast_observations_path=obs_file,
                env={"ENV": "test"},
            )
            by_rule = {f.rule_id: f for f in report.findings}
            self.assertIn("sast.cwe-094.code-injection", by_rule)
            confirmed_eval = by_rule["sast.cwe-094.code-injection"]
            self.assertEqual(confirmed_eval.status, FindingStatus.CONFIRMED)
            self.assertEqual(set(confirmed_eval.engines), {"sast", "iast"})
            self.assertGreater(confirmed_eval.confidence, 0.98)
            # SAST pickle finding is preserved even if pickle.dumps(dict) didn't invoke find_class
            self.assertIn("sast.cwe-502.insecure-deserialization", by_rule)

    def test_iast_captures_path_traversal_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reader = root / "reader.py"
            reader.write_text(
                "def read_rel(base):\n"
                "    try:\n"
                "        open(base + '/../nonexistent_pg_test.txt', 'r')\n"
                "    except FileNotFoundError:\n"
                "        pass\n",
                encoding="utf-8",
            )
            spec = importlib.util.spec_from_file_location("iast_reader_app", reader)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)

            with IASTSession(target_root=root, env={"ENV": "test"}, opt_in=True) as session:
                mod.read_rel(str(root))

            obs_rules = {o.rule_id for o in session.observations}
            self.assertIn("iast.cwe-022.path-traversal", obs_rules)

    def test_cli_blocks_iast_without_test_mode_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rc = pg_cli(["scan", tmp, "--engines", "iast"])
            self.assertEqual(rc, EXIT_CONFIG_OR_GUARDRAIL_ERROR)


if __name__ == "__main__":
    unittest.main()
