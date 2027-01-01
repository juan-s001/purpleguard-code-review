"""Tests for DAST boolean differential SQLi probe (vulnerable vs fixed twin)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlparse

from purpleguard.engines.dast import DASTEngine
from purpleguard.models import ScanContext

_ROUTE_SRC = """\
from flask import Flask, request
app = Flask(__name__)

@app.route("/item")
def item():
    q = request.args.get("q", "1")
    return f"item {q}"
"""


class _BoolSQLiHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        if parsed.path == "/item":
            val = params.get("q", [""])[0]
            if "1=2" in val:
                body = b"<html><body>not found</body></html>"
                status = 404
            elif val == "1" or "1=1" in val:
                body = b"<html><body>item details for record #1 (active)</body></html>"
                status = 200
            else:
                body = b"<html><body>ok</body></html>"
                status = 200
        else:
            body = b"ok"
            status = 200
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class _FixedHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"<html><body>not found</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def _serve(handler_cls: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    host, port = srv.server_address
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://{host}:{port}"


class _NoisyHandler(BaseHTTPRequestHandler):
    # Forces the exact digit-length coincidence (42, 87, 9) that flaked single-shot len() comparison.
    _seq = ["42", "87", "9", "103", "5", "77", "8", "1234", "1", "99"]
    _idx = 0

    def do_GET(self) -> None:
        val = type(self)._seq[type(self)._idx % len(type(self)._seq)]
        type(self)._idx += 1
        body = f"<html><body>ts=2027-01-01T00:00:{val}Z rand={val}</body></html>".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class TestDASTBooleanSQLi(unittest.TestCase):
    def test_detects_boolean_differential_sqli(self) -> None:
        srv, url = _serve(_BoolSQLiHandler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                app = Path(tmp) / "app.py"
                app.write_text(_ROUTE_SRC, encoding="utf-8")
                res = DASTEngine().run(ScanContext(target=Path(tmp), files=[app], dast_target_url=url))
                hits = [f for f in res.findings if f.rule_id == "dast.cwe-089.sql-boolean-probe"]
                self.assertEqual(len(hits), 1, res.findings)
                self.assertIn("CWE-89", hits[0].cwe)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_fixed_twin_has_no_boolean_sqli_finding(self) -> None:
        srv, url = _serve(_FixedHandler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                app = Path(tmp) / "app.py"
                app.write_text(_ROUTE_SRC, encoding="utf-8")
                res = DASTEngine().run(ScanContext(target=Path(tmp), files=[app], dast_target_url=url))
                hits = [f for f in res.findings if f.rule_id == "dast.cwe-089.sql-boolean-probe"]
                self.assertEqual(hits, [])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_noisy_route_produces_zero_boolean_sqli_fps(self) -> None:
        _NoisyHandler._idx = 0
        srv, url = _serve(_NoisyHandler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                app = Path(tmp) / "app.py"
                app.write_text(_ROUTE_SRC, encoding="utf-8")
                for _ in range(10):
                    res = DASTEngine().run(ScanContext(target=Path(tmp), files=[app], dast_target_url=url))
                    hits = [f for f in res.findings if f.rule_id == "dast.cwe-089.sql-boolean-probe"]
                    self.assertEqual(hits, [], res.findings)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
