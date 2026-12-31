"""End-to-end test proving IASTSession + load_iast_observations + SAST corroborate into CONFIRMED."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest

from purpleguard.correlation import correlate_findings
from purpleguard.engines.iast import IASTSession, load_iast_observations
from purpleguard.engines.sast import SASTEngine
from purpleguard.models import FindingStatus, ScanContext


class _FakeConn:
    def __init__(self, sess: IASTSession) -> None:
        self._sess = sess

    def execute(self, query: str) -> list[object]:
        self._sess.record_sql(query)
        return []


class TestIASTEndToEnd(unittest.TestCase):
    def test_sast_plus_iast_corroborates_into_confirmed_sql_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_py = root / "app.py"
            source = (
                'def find_user(conn, user_id):\n'
                '    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
                '    return conn.execute(query)\n'
            )
            app_py.write_text(source, encoding="utf-8")
            obs_path = root / ".purpleguard-iast.json"

            spec = importlib.util.spec_from_file_location("iast_demo_app", app_py)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)

            with IASTSession(
                target_root=root,
                opt_in=True,
                env={"PURPLEGUARD_TEST_MODE": "1"},
            ) as sess:
                mod.find_user(_FakeConn(sess), "1 OR 1=1")
            sess.save(obs_path)

            iast_findings = load_iast_observations(obs_path)
            self.assertEqual(len(iast_findings), 1)
            sast_res = SASTEngine().run(ScanContext(target=root, files=[app_py]))
            correlated = correlate_findings(sast_res.findings + iast_findings)

            confirmed = [
                f
                for f in correlated
                if f.status == FindingStatus.CONFIRMED
                and "CWE-89" in f.cwe
                and {"sast", "iast"}.issubset(set(f.engines))
            ]
            self.assertEqual(len(confirmed), 1, f"Expected 1 CONFIRMED SAST+IAST finding, got {correlated}")
            self.assertEqual({ev.engine for ev in confirmed[0].evidence}, {"sast", "iast"})


if __name__ == "__main__":
    unittest.main()
