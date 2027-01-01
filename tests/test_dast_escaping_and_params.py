"""Tests verifying DAST extracts real query params and confirms unescaped HTML reflection."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import html
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlparse

from purpleguard.engines.dast import DASTEngine, discover_api_routes
from purpleguard.models import ScanContext

_FLASK_ID_SRC = """\
from flask import Flask, request
app = Flask(__name__)

@app.route("/profile")
def profile():
    user_id = request.args.get("id", "1")
    return f"<html><body>{user_id}</body></html>"
"""


class _UnescapedHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        val = params.get("id", [""])[0]
        body = f"<html><body>{val}</body></html>".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class _EscapedHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        val = html.escape(params.get("id", [""])[0])
        body = f"<html><body>{val}</body></html>".encode("utf-8")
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


class TestDASTParamsAndEscaping(unittest.TestCase):
    def test_discovers_real_flask_query_param_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "app.py"
            p.write_text(_FLASK_ID_SRC, encoding="utf-8")
            routes = discover_api_routes(Path(tmp), [p])
            self.assertEqual(len(routes), 1)
            self.assertEqual(routes[0].query_param, "id")

    def test_flags_unescaped_html_and_ignores_escaped_reflection(self) -> None:
        srv_u, url_u = _serve(_UnescapedHandler)
        srv_e, url_e = _serve(_EscapedHandler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp) / "app.py"
                p.write_text(_FLASK_ID_SRC, encoding="utf-8")

                res_u = DASTEngine().run(ScanContext(target=Path(tmp), files=[p], dast_target_url=url_u))
                hits_u = [f for f in res_u.findings if f.rule_id == "dast.reflected-input-html"]
                self.assertEqual(len(hits_u), 1, res_u.findings)
                self.assertEqual(hits_u[0].location.parameter, "id")

                res_e = DASTEngine().run(ScanContext(target=Path(tmp), files=[p], dast_target_url=url_e))
                hits_e = [f for f in res_e.findings if f.rule_id == "dast.reflected-input-html"]
                self.assertEqual(hits_e, [], res_e.findings)
        finally:
            srv_u.shutdown()
            srv_u.server_close()
            srv_e.shutdown()
            srv_e.server_close()


if __name__ == "__main__":
    unittest.main()
