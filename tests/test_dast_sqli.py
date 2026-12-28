"""Tests for safe, non-destructive error-based SQLi probing in DASTEngine."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from purpleguard.engines.dast import _HTTPResp
from purpleguard.engines.registry import run_scan


class TestDastErrorBasedSqli(unittest.TestCase):
    def test_detects_error_based_sqli_on_vuln_route_only(self) -> None:
        def fake_request(self: object, url: str, method: str = "GET", **_kwargs: object) -> _HTTPResp:
            if "/vuln" in url and "%27" in url:
                return _HTTPResp(
                    status=500,
                    headers={"content-type": "text/html"},
                    raw_headers=[],
                    body="sqlite3.OperationalError: unrecognized token",
                )
            if "/already-err" in url:
                return _HTTPResp(
                    status=500,
                    headers={"content-type": "text/html"},
                    raw_headers=[],
                    body="sqlite3.OperationalError: baseline error",
                )
            return _HTTPResp(
                status=200,
                headers={"content-type": "text/html"},
                raw_headers=[],
                body="<html>ok</html>",
            )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                "from flask import Flask, request\n"
                "app = Flask(__name__)\n"
                '@app.route("/vuln")\n'
                "def vuln():\n"
                '    return request.args.get("id")\n'
                '@app.route("/safe")\n'
                "def safe():\n"
                '    return request.args.get("id")\n'
                '@app.route("/already-err")\n'
                "def already_err():\n"
                '    return request.args.get("id")\n',
                encoding="utf-8",
            )
            with patch("purpleguard.engines.dast._SafeHTTPClient.request", new=fake_request):
                rep = run_scan(
                    root,
                    selected_engines=["dast"],
                    dast_target_url="http://127.0.0.1:8080",
                )

            sqli_hits = [f for f in rep.findings if f.rule_id == "dast.cwe-089.sql-error-probe"]
            self.assertEqual(len(sqli_hits), 1)
            self.assertEqual(sqli_hits[0].location.endpoint, "GET /vuln")
            self.assertIsNotNone(sqli_hits[0].location.parameter)


if __name__ == "__main__":
    unittest.main()
