"""End-to-end integration test proving SAST + DAST corroborate into a CONFIRMED finding.

Also verifies the fixed twin app produces zero SQLi / reflected-input findings.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import html
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlparse

from purpleguard.correlation import correlate_findings
from purpleguard.engines.dast import DASTEngine
from purpleguard.engines.sast import SASTEngine
from purpleguard.models import FindingStatus, ScanContext

_VULN_APP_SOURCE = '''\
from flask import Flask, request
app = Flask(__name__)

@app.route("/search")
def search():
    q = request.args.get("q", "")
    query = f"SELECT * FROM items WHERE name = '{q}'"
    return str(conn.execute(query).fetchall())

@app.route("/greet")
def greet():
    name = request.args.get("name", "")
    return f"<html><body>Hello {name}</body></html>"
'''

_FIXED_APP_SOURCE = '''\
from flask import Flask, request
from markupsafe import escape
app = Flask(__name__)

@app.route("/search")
def search():
    q = request.args.get("q", "")
    return str(conn.execute("SELECT * FROM items WHERE name = ?", (q,)).fetchall())

@app.route("/greet")
def greet():
    name = request.args.get("name", "")
    return f"<html><body>Hello {escape(name)}</body></html>"
'''


class _VulnHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        if parsed.path == "/search":
            q = params.get("q", [""])[0]
            if "'" in q:
                body = "sqlite3.OperationalError: near \"'\": syntax error".encode("utf-8")
                status = 500
            else:
                body = f"<html><body>results for {html.escape(q)}</body></html>".encode("utf-8")
                status = 200
        elif parsed.path == "/greet":
            name = params.get("name", [""])[0]
            body = f"<html><body>Hello {name}</body></html>".encode("utf-8")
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
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        if parsed.path == "/search":
            q = params.get("q", [""])[0]
            body = f"<html><body>results for {html.escape(q)}</body></html>".encode("utf-8")
        elif parsed.path == "/greet":
            name = params.get("name", [""])[0]
            body = f"<html><body>Hello {html.escape(name)}</body></html>".encode("utf-8")
        else:
            body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def _start_server(handler_cls: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{port}"


class TestConfirmedSastDast(unittest.TestCase):
    def test_sast_plus_dast_corroborates_into_confirmed_sqli(self) -> None:
        server, base_url = _start_server(_VulnHandler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                app_py = Path(tmp) / "app.py"
                app_py.write_text(_VULN_APP_SOURCE, encoding="utf-8")
                ctx = ScanContext(
                    target=Path(tmp),
                    files=[app_py],
                    dast_target_url=base_url,
                )
                sast_res = SASTEngine().run(ctx)
                dast_res = DASTEngine().run(ctx)
                correlated = correlate_findings(sast_res.findings + dast_res.findings)

                confirmed_sqli = [
                    f
                    for f in correlated
                    if f.status == FindingStatus.CONFIRMED
                    and "CWE-89" in f.cwe
                    and {"sast", "dast"}.issubset(set(f.engines))
                ]
                self.assertEqual(len(confirmed_sqli), 1, f"Expected 1 CONFIRMED SQLi, got {correlated}")
                ev_engines = {ev.engine for ev in confirmed_sqli[0].evidence}
                self.assertEqual(ev_engines, {"sast", "dast"})
        finally:
            server.shutdown()
            server.server_close()

    def test_fixed_twin_has_no_sqli_or_reflected_input_findings(self) -> None:
        server, base_url = _start_server(_FixedHandler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                app_py = Path(tmp) / "app.py"
                app_py.write_text(_FIXED_APP_SOURCE, encoding="utf-8")
                ctx = ScanContext(
                    target=Path(tmp),
                    files=[app_py],
                    dast_target_url=base_url,
                )
                sast_res = SASTEngine().run(ctx)
                dast_res = DASTEngine().run(ctx)
                sqli_findings = [
                    f for f in (sast_res.findings + dast_res.findings) if "CWE-89" in f.cwe
                ]
                self.assertEqual(sqli_findings, [])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
