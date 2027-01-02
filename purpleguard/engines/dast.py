"""Phase 3: DAST Engine — safe, non-destructive runtime probes, localhost-only by default.

Design highlights:
- Enforces REQ-GRD-007 (loopback/localhost-only unless explicitly allowlisted).
- Enforces request budgets and rate limits; read-only probes only.
- Code-to-API route discovery (Flask, FastAPI, Express, Go, OpenAPI JSON) to map
  runtime observations back to source endpoints for SAST + DAST correlation.
- Checks: security headers, cookie flags, CORS misconfigurations, sensitive paths
  (.env, .git/HEAD, /swagger.json), TRACE method, GraphQL introspection,
  response PII / stack-trace leakage, and benign canary reflection (CWE-79).
"""

from __future__ import annotations

from dataclasses import dataclass
import http.client
import json
from pathlib import Path
import re
import secrets
import time
from urllib.parse import urlencode, urljoin, urlparse

from purpleguard.guardrails import redact_secret, validate_dast_target
from purpleguard.models import (
    EngineResult,
    EngineStatus,
    Evidence,
    Finding,
    Location,
    Remediation,
    ScanContext,
    SecurityEngine,
    Severity,
    compute_fingerprint,
)

_REQUIRED_HEADERS: tuple[tuple[str, str, str, Severity], ...] = (
    (
        "content-security-policy",
        "dast.missing-csp",
        "Missing Content-Security-Policy (CSP) header",
        Severity.MEDIUM,
    ),
    (
        "x-content-type-options",
        "dast.missing-x-content-type-options",
        "Missing X-Content-Type-Options: nosniff header",
        Severity.LOW,
    ),
    (
        "x-frame-options",
        "dast.missing-x-frame-options",
        "Missing X-Frame-Options clickjacking protection header",
        Severity.LOW,
    ),
    (
        "referrer-policy",
        "dast.missing-referrer-policy",
        "Missing Referrer-Policy header",
        Severity.LOW,
    ),
)

_SENSITIVE_PATHS: tuple[tuple[str, str, str, re.Pattern[str], Severity], ...] = (
    (
        "/.env",
        "dast.exposed-dotenv",
        "Exposed .env file over HTTP",
        re.compile(r"^[A-Z0-9_]{2,}\s*=\s*\S+", re.MULTILINE),
        Severity.CRITICAL,
    ),
    (
        "/.git/HEAD",
        "dast.exposed-git-head",
        "Exposed .git repository metadata over HTTP",
        re.compile(r"ref:\s*refs/heads/"),
        Severity.HIGH,
    ),
    (
        "/swagger.json",
        "dast.exposed-swagger",
        "Exposed OpenAPI/Swagger specification endpoint",
        re.compile(r'"(?:openapi|swagger)"\s*:'),
        Severity.INFO,
    ),
)

_STACK_TRACE_RE = re.compile(
    r"(?:Traceback \(most recent call last\):|Exception in thread|at [a-zA-Z0-9_.$]+\([A-Za-z0-9_]+\.java:\d+\)|Fatal error:.*on line \d+)"
)
_SSN_RE = re.compile(r"\b(\d{3}-\d{2}-\d{4})\b")
_CANARY = "pgcanary7x9k2"

# Route discovery patterns across Python (Flask/FastAPI), JS/TS (Express), and Go
_PY_ROUTE_RE = re.compile(
    r"""@\w+\.(?:route|get|post|put|delete|patch)\s*\(\s*["'](/[^"']*)["']"""
)
_JS_ROUTE_RE = re.compile(
    r"""\b(?:app|router)\.(?:get|post|put|delete|patch|all)\s*\(\s*["'](/[^"']*)["']"""
)
_GO_ROUTE_RE = re.compile(
    r"""\b(?:http\.HandleFunc|mux\.HandleFunc|r\.(?:GET|POST|PUT|DELETE))\s*\(\s*["'](/[^"']*)["']"""
)


@dataclass(frozen=True)
class DiscoveredRoute:
    path: str
    source_file: str | None = None
    query_param: str | None = None


_PY_QPARAM_RE = re.compile(
    r"""(?:request\.(?:args|GET|query_params)(?:\.get\s*\(\s*|\[\s*)|Query\s*\([^)]*alias\s*=\s*)["']([A-Za-z_][A-Za-z0-9_\-]*)["']"""
)
_JS_QPARAM_RE = re.compile(r"""req\.query\.([A-Za-z_][A-Za-z0-9_]*)""")
_GO_QPARAM_RE = re.compile(r"""Query\(\)\.Get\(\s*["']([A-Za-z_][A-Za-z0-9_\-]*)["']""")


def discover_api_routes(target: Path, files: list[Path]) -> list[DiscoveredRoute]:
    """Discover API endpoints from source code and OpenAPI/Swagger JSON files."""
    root = target.resolve()
    routes: dict[str, DiscoveredRoute] = {}

    for file_path in files:
        rel = (
            file_path.name
            if root.is_file()
            else file_path.resolve().relative_to(root).as_posix()
        )
        suffix = file_path.suffix.lower()
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if suffix == ".py":
            for m in _PY_ROUTE_RE.finditer(text):
                route = m.group(1)
                if "<" not in route and "{" not in route:
                    window = text[m.end() : m.end() + 400]
                    next_route = _PY_ROUTE_RE.search(window)
                    if next_route:
                        window = window[: next_route.start()]
                    qp_m = _PY_QPARAM_RE.search(window)
                    routes.setdefault(
                        route,
                        DiscoveredRoute(path=route, source_file=rel, query_param=qp_m.group(1) if qp_m else None),
                    )
        elif suffix in (".js", ".ts", ".jsx", ".tsx"):
            for m in _JS_ROUTE_RE.finditer(text):
                route = m.group(1)
                if ":" not in route:
                    window = text[m.end() : m.end() + 400]
                    next_route = _JS_ROUTE_RE.search(window)
                    if next_route:
                        window = window[: next_route.start()]
                    qp_m = _JS_QPARAM_RE.search(window)
                    routes.setdefault(
                        route,
                        DiscoveredRoute(path=route, source_file=rel, query_param=qp_m.group(1) if qp_m else None),
                    )
        elif suffix == ".go":
            for m in _GO_ROUTE_RE.finditer(text):
                route = m.group(1)
                if "{" not in route and ":" not in route:
                    window = text[m.end() : m.end() + 400]
                    next_route = _GO_ROUTE_RE.search(window)
                    if next_route:
                        window = window[: next_route.start()]
                    qp_m = _GO_QPARAM_RE.search(window)
                    routes.setdefault(
                        route,
                        DiscoveredRoute(path=route, source_file=rel, query_param=qp_m.group(1) if qp_m else None),
                    )
        elif suffix == ".json" and any(k in file_path.name.lower() for k in ("openapi", "swagger")):
            try:
                spec = json.loads(text)
            except ValueError:
                continue
            if isinstance(spec, dict) and isinstance(spec.get("paths"), dict):
                for route_path, ops in spec["paths"].items():
                    if not isinstance(route_path, str) or "{" in route_path:
                        continue
                    qparam: str | None = None
                    if isinstance(ops, dict) and isinstance(ops.get("get"), dict):
                        for p in ops["get"].get("parameters", []) or []:
                            if isinstance(p, dict) and p.get("in") == "query" and p.get("name"):
                                qparam = str(p["name"])
                                break
                    routes.setdefault(
                        route_path,
                        DiscoveredRoute(path=route_path, source_file=rel, query_param=qparam),
                    )

    return sorted(routes.values(), key=lambda r: r.path)


@dataclass
class _HTTPResp:
    status: int
    headers: dict[str, str]
    raw_headers: list[tuple[str, str]]
    body: str


class _SafeHTTPClient:
    """Rate-limited, budget-capped, non-destructive HTTP client."""

    def __init__(self, max_requests: int = 40, min_interval_s: float = 0.0, timeout_s: float = 4.0) -> None:
        self.max_requests = max(1, max_requests)
        self.min_interval_s = max(0.0, min_interval_s)
        self.timeout_s = timeout_s
        self.requests_sent = 0
        self._last_ts = 0.0

    def request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> _HTTPResp | None:
        if self.requests_sent >= self.max_requests:
            return None
        if self.min_interval_s > 0.0 and self._last_ts > 0.0:
            elapsed = time.monotonic() - self._last_ts
            if elapsed < self.min_interval_s:
                time.sleep(self.min_interval_s - elapsed)

        req_headers = {"User-Agent": "PurpleGuard-DAST/0.2 (non-destructive)"}
        if headers:
            req_headers.update(headers)

        parsed = urlparse(url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        target_path = parsed.path or "/"
        if parsed.query:
            target_path = f"{target_path}?{parsed.query}"

        self.requests_sent += 1
        self._last_ts = time.monotonic()

        conn: http.client.HTTPConnection | None = None
        try:
            conn = (
                http.client.HTTPSConnection(host, port, timeout=self.timeout_s)
                if parsed.scheme == "https"
                else http.client.HTTPConnection(host, port, timeout=self.timeout_s)
            )
            conn.request(method, target_path, body=body, headers=req_headers)
            resp = conn.getresponse()
            raw_hdrs = list(resp.getheaders())
            hdr_map = {k.lower(): v for k, v in raw_hdrs}
            text = resp.read(65536).decode("utf-8", errors="ignore")
            return _HTTPResp(status=resp.status, headers=hdr_map, raw_headers=raw_hdrs, body=text)
        except (http.client.HTTPException, OSError, TimeoutError):
            return None
        finally:
            if conn is not None:
                conn.close()


def _make_dast_finding(
    *,
    rule_id: str,
    title: str,
    cwe: str,
    severity: Severity,
    confidence: float,
    endpoint: str,
    summary: str,
    remediation: str,
    parameter: str | None = None,
    snippet: str | None = None,
    source_path: str | None = None,
) -> Finding:
    anchor = f"{endpoint}|{parameter or ''}|{rule_id}"
    fp = compute_fingerprint(rule_id, source_path, anchor)
    return Finding(
        rule_id=rule_id,
        title=title,
        cwe=[cwe],
        engines=["dast"],
        severity=severity,
        confidence=confidence,
        location=Location(
            kind="endpoint",
            path=source_path,
            endpoint=endpoint,
            parameter=parameter,
        ),
        evidence=[Evidence(engine="dast", summary=summary, snippet=snippet)],
        remediation=Remediation(summary=remediation, rotate_first=False),
        fingerprint=fp,
    )


_SQL_ERROR_RE = re.compile(
    r"(?i)(?:"
    r"sqlite3\.OperationalError|SQLITE_ERROR|near \".*\": syntax error|unrecognized token|"
    r"SQL syntax.*?MySQL|Warning.*?\bmysqli?_|\bMySQLSyntaxErrorException\b|"
    r"PostgreSQL.*?ERROR|PG::SyntaxError|psycopg2\.errors\.|unterminated quoted string|"
    r"ORA-\d{5}|Oracle error|"
    r"Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark after the character string|"
    r"SQLSTATE\[[0-9A-Z]{5}\]"
    r")"
)
_SQLI_PROBE_VALUE = "pg_sqli_probe'"


class DASTEngine(SecurityEngine):
    engine_id = "dast"
    status = EngineStatus.READY
    description = "Safe, non-destructive runtime probes (headers, CORS, cookies, exposures, GraphQL, PII, canary reflection; localhost-only by default)"

    def _probe_baseline_headers_and_cookies(
        self,
        base_url: str,
        scheme: str,
        root_resp: _HTTPResp,
    ) -> list[Finding]:
        findings: list[Finding] = []
        for hdr_name, rule_id, title, sev in _REQUIRED_HEADERS:
            if hdr_name not in root_resp.headers:
                findings.append(
                    _make_dast_finding(
                        rule_id=rule_id,
                        title=title,
                        cwe="CWE-693",
                        severity=sev,
                        confidence=0.92,
                        endpoint="GET /",
                        summary=f"HTTP response from {base_url}/ omitted security header '{hdr_name}'.",
                        remediation=f"Configure the server/reverse proxy to send a strict '{hdr_name}' header.",
                    )
                )

        if scheme == "https" and "strict-transport-security" not in root_resp.headers:
            findings.append(
                _make_dast_finding(
                    rule_id="dast.missing-hsts",
                    title="Missing Strict-Transport-Security (HSTS) header over HTTPS",
                    cwe="CWE-319",
                    severity=Severity.MEDIUM,
                    confidence=0.92,
                    endpoint="GET /",
                    summary="HTTPS response omitted Strict-Transport-Security header.",
                    remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
                )
            )

        for banner_hdr in ("x-powered-by",):
            if banner_hdr in root_resp.headers:
                findings.append(
                    _make_dast_finding(
                        rule_id="dast.tech-banner-disclosure",
                        title=f"Technology version disclosed via {banner_hdr} header",
                        cwe="CWE-200",
                        severity=Severity.INFO,
                        confidence=0.90,
                        endpoint="GET /",
                        summary=f"Response exposed '{banner_hdr}: {root_resp.headers[banner_hdr]}'.",
                        remediation=f"Remove or suppress the '{banner_hdr}' header in production responses.",
                    )
                )

        for k, v in root_resp.raw_headers:
            if k.lower() != "set-cookie":
                continue
            lower_v = v.lower()
            cookie_name = v.split("=", 1)[0].strip()
            missing_flags = []
            if "httponly" not in lower_v:
                missing_flags.append("HttpOnly")
            if "samesite" not in lower_v:
                missing_flags.append("SameSite")
            if scheme == "https" and "secure" not in lower_v:
                missing_flags.append("Secure")
            if missing_flags:
                findings.append(
                    _make_dast_finding(
                        rule_id="dast.insecure-cookie-flags",
                        title=f"Cookie '{cookie_name}' missing security attribute(s): {', '.join(missing_flags)}",
                        cwe="CWE-614",
                        severity=Severity.MEDIUM,
                        confidence=0.93,
                        endpoint="GET /",
                        parameter=cookie_name,
                        summary=f"Set-Cookie for '{cookie_name}' omitted {', '.join(missing_flags)}.",
                        remediation="Set HttpOnly, Secure, and SameSite=Lax/Strict on session and auth cookies.",
                    )
                )
        return findings

    def _probe_cors_and_trace(
        self,
        client: _SafeHTTPClient,
        base_url: str,
    ) -> list[Finding]:
        findings: list[Finding] = []
        probe_origin = "https://untrusted.purpleguard.invalid"
        cors_resp = client.request(base_url + "/", headers={"Origin": probe_origin})
        if cors_resp is not None:
            acao = cors_resp.headers.get("access-control-allow-origin", "").strip()
            acac = cors_resp.headers.get("access-control-allow-credentials", "").strip().lower()
            if acao == probe_origin or (acao == "*" and acac == "true"):
                findings.append(
                    _make_dast_finding(
                        rule_id="dast.cors-misconfiguration",
                        title="Permissive CORS policy allows arbitrary origins",
                        cwe="CWE-942",
                        severity=Severity.HIGH if acac == "true" else Severity.MEDIUM,
                        confidence=0.95,
                        endpoint="GET /",
                        summary=f"Server returned Access-Control-Allow-Origin: {acao!r} (credentials={acac or 'false'}) for untrusted Origin.",
                        remediation="Validate Origin against a strict allowlist of trusted domains and never reflect arbitrary origins with credentials.",
                    )
                )

        trace_resp = client.request(base_url + "/", method="TRACE")
        if trace_resp is not None and trace_resp.status == 200:
            findings.append(
                _make_dast_finding(
                    rule_id="dast.http-trace-enabled",
                    title="HTTP TRACE method enabled",
                    cwe="CWE-693",
                    severity=Severity.LOW,
                    confidence=0.92,
                    endpoint="TRACE /",
                    summary="Server responded 200 OK to HTTP TRACE request.",
                    remediation="Disable the HTTP TRACE method on the web server/load balancer.",
                )
            )
        return findings

    def _probe_exposures_and_graphql(
        self,
        client: _SafeHTTPClient,
        base_url: str,
    ) -> list[Finding]:
        findings: list[Finding] = []
        for sens_path, rule_id, title, body_re, sev in _SENSITIVE_PATHS:
            resp = client.request(urljoin(base_url + "/", sens_path.lstrip("/")))
            if resp is not None and resp.status == 200 and body_re.search(resp.body):
                findings.append(
                    _make_dast_finding(
                        rule_id=rule_id,
                        title=title,
                        cwe="CWE-200",
                        severity=sev,
                        confidence=0.96,
                        endpoint=f"GET {sens_path}",
                        summary=f"Sensitive resource '{sens_path}' returned HTTP 200 with matching content signature.",
                        remediation=f"Block public HTTP access to '{sens_path}' and rotate any exposed credentials.",
                    )
                )

        gql_body = json.dumps({"query": "{ __schema { queryType { name } } }"}).encode("utf-8")
        gql_resp = client.request(
            base_url + "/graphql",
            method="POST",
            headers={"Content-Type": "application/json"},
            body=gql_body,
        )
        if gql_resp is not None and gql_resp.status == 200 and '"__schema"' in gql_resp.body:
            findings.append(
                _make_dast_finding(
                    rule_id="dast.graphql-introspection-enabled",
                    title="GraphQL introspection enabled",
                    cwe="CWE-200",
                    severity=Severity.MEDIUM,
                    confidence=0.94,
                    endpoint="POST /graphql",
                    summary="GraphQL endpoint returned full __schema metadata to an unauthenticated introspection query.",
                    remediation="Disable GraphQL introspection in production environments.",
                )
            )
        return findings

    @staticmethod
    def _bool_sig(resp: _HTTPResp) -> tuple[int, str]:
        return (resp.status, re.sub(r"\d+", "<N>", resp.body))

    def _probe_route_sqli(
        self,
        client: _SafeHTTPClient,
        base_url: str,
        route: DiscoveredRoute,
        param_name: str,
        resp: _HTTPResp,
    ) -> list[Finding]:
        findings: list[Finding] = []
        error_sqli_found = False
        if not _SQL_ERROR_RE.search(resp.body):
            sqli_url = f"{base_url}{route.path}?{urlencode({param_name: _SQLI_PROBE_VALUE})}"
            sqli_resp = client.request(sqli_url)
            if sqli_resp is not None:
                m_err = _SQL_ERROR_RE.search(sqli_resp.body)
                if m_err:
                    error_sqli_found = True
                    err_sig = m_err.group(0)[:80]
                    findings.append(
                        _make_dast_finding(
                            rule_id="dast.cwe-089.sql-error-probe",
                            title=f"Error-based SQL Injection indicator on {route.path} ({param_name})",
                            cwe="CWE-89",
                            severity=Severity.HIGH,
                            confidence=0.89,
                            endpoint=f"GET {route.path}",
                            parameter=param_name,
                            source_path=route.source_file,
                            summary=(
                                f"Benign syntax-quote probe on '{param_name}' triggered a database error "
                                f"signature ({err_sig!r}) absent from the baseline response."
                            ),
                            snippet=f"GET {route.path}?{urlencode({param_name: _SQLI_PROBE_VALUE})} -> HTTP {sqli_resp.status}",
                            remediation="Use parameterized queries (bind variables) instead of string concatenation or interpolation.",
                        )
                    )

        # Safe, non-destructive boolean differential SQLi probe (1 vs 1 AND 1=1 vs 1 AND 1=2)
        # Uses digit/timestamp-normalized signatures plus a 2nd confirmation round so noisy routes do not flake.
        if error_sqli_found or route.path == "/":
            return findings
        base_num_resp = client.request(f"{base_url}{route.path}?{urlencode({param_name: '1'})}")
        true_resp = client.request(f"{base_url}{route.path}?{urlencode({param_name: '1 AND 1=1'})}")
        false_resp = client.request(f"{base_url}{route.path}?{urlencode({param_name: '1 AND 1=2'})}")
        if base_num_resp is None or true_resp is None or false_resp is None:
            return findings
        base_sig = self._bool_sig(base_num_resp)
        true_sig = self._bool_sig(true_resp)
        false_sig = self._bool_sig(false_resp)
        if base_sig == true_sig and true_sig != false_sig:
            true_resp2 = client.request(f"{base_url}{route.path}?{urlencode({param_name: '1 AND 1=1'})}")
            false_resp2 = client.request(f"{base_url}{route.path}?{urlencode({param_name: '1 AND 1=2'})}")
            if (
                true_resp2 is not None
                and false_resp2 is not None
                and self._bool_sig(true_resp2) == true_sig
                and self._bool_sig(false_resp2) == false_sig
            ):
                findings.append(
                    _make_dast_finding(
                        rule_id="dast.cwe-089.sql-boolean-probe",
                        title=f"Boolean-based SQL Injection differential on {route.path} ({param_name})",
                        cwe="CWE-89",
                        severity=Severity.HIGH,
                        confidence=0.88,
                        endpoint=f"GET {route.path}",
                        parameter=param_name,
                        source_path=route.source_file,
                        summary=(
                            f"Parameter '{param_name}' consistently returned baseline-matching response for '1 AND 1=1' "
                            f"(HTTP {true_resp.status}, {len(true_resp.body)}B) and diverged for '1 AND 1=2' "
                            f"(HTTP {false_resp.status}, {len(false_resp.body)}B) across two rounds."
                        ),
                        snippet=f"GET {route.path}?{param_name}=1+AND+1=1 ({true_resp.status}/{len(true_resp.body)}B) vs 1+AND+1=2 ({false_resp.status}/{len(false_resp.body)}B)",
                        remediation="Use parameterized queries (bind variables) instead of string concatenation or interpolation.",
                    )
                )
        return findings

    def _probe_route(
        self,
        client: _SafeHTTPClient,
        base_url: str,
        route: DiscoveredRoute,
        run_canary: str,
    ) -> list[Finding]:
        findings: list[Finding] = []
        param_name = route.query_param or "q"
        probe_url = f"{base_url}{route.path}?{urlencode({param_name: run_canary})}"
        resp = client.request(probe_url)
        if resp is None:
            return findings

        if _STACK_TRACE_RE.search(resp.body):
            findings.append(
                _make_dast_finding(
                    rule_id="dast.stack-trace-disclosure",
                    title="Application stack trace leaked in HTTP response",
                    cwe="CWE-209",
                    severity=Severity.MEDIUM,
                    confidence=0.92,
                    endpoint=f"GET {route.path}",
                    source_path=route.source_file,
                    summary=f"GET {route.path} returned raw exception/stack-trace output.",
                    remediation="Disable debug error pages in production and return generic error responses.",
                )
            )

        ssn_match = _SSN_RE.search(resp.body)
        if ssn_match:
            redacted = redact_secret(ssn_match.group(1))
            findings.append(
                _make_dast_finding(
                    rule_id="dast.pii-exposure",
                    title="Unmasked PII (SSN pattern) exposed in API response",
                    cwe="CWE-359",
                    severity=Severity.HIGH,
                    confidence=0.88,
                    endpoint=f"GET {route.path}",
                    source_path=route.source_file,
                    summary=f"API response from GET {route.path} contained an unmasked SSN-like value ({redacted}).",
                    remediation="Remove or mask PII fields from API responses and enforce field-level authorization.",
                )
            )

        ctype = resp.headers.get("content-type", "").lower()
        if "text/html" in ctype and run_canary in resp.body:
            xss_probe = f"<{run_canary}>"
            xss_resp = client.request(f"{base_url}{route.path}?{urlencode({param_name: xss_probe})}")
            if xss_resp is not None and xss_probe in xss_resp.body:
                findings.append(
                    _make_dast_finding(
                        rule_id="dast.reflected-input-html",
                        title="Unescaped query parameter reflected in HTML response",
                        cwe="CWE-79",
                        severity=Severity.HIGH,
                        confidence=0.90,
                        endpoint=f"GET {route.path}",
                        parameter=param_name,
                        source_path=route.source_file,
                        summary=f"Benign probe '{xss_probe}' in parameter '{param_name}' was reflected unescaped in text/html response.",
                        snippet=f"GET {route.path}?{urlencode({param_name: xss_probe})} -> reflected verbatim",
                        remediation="Contextually HTML-escape all user-controlled values and enforce a strict CSP.",
                    )
                )

        findings.extend(self._probe_route_sqli(client, base_url, route, param_name, resp))
        return findings

    def _probe_discovered_routes(
        self,
        client: _SafeHTTPClient,
        base_url: str,
        context: ScanContext,
    ) -> list[Finding]:
        findings: list[Finding] = []
        run_canary = f"pgc{secrets.token_hex(4)}"
        routes = discover_api_routes(context.target, context.files)
        probe_routes = [DiscoveredRoute(path="/", query_param="q")] + routes[:10]
        checked_paths: set[str] = set()
        for route in probe_routes:
            if route.path in checked_paths:
                continue
            checked_paths.add(route.path)
            findings.extend(self._probe_route(client, base_url, route, run_canary))
        return findings

    def run(self, context: ScanContext) -> EngineResult:
        if not context.dast_target_url:
            return EngineResult(
                engine_id=self.engine_id,
                status=self.status,
                findings=[],
                notes=["DAST skipped: no --dast-url target specified (SAST findings preserved)."],
            )

        # Guardrail REQ-GRD-007: localhost-only unless explicitly allowlisted
        validate_dast_target(
            context.dast_target_url,
            allow_remote=context.dast_allow_remote,
        )

        base_url = context.dast_target_url.rstrip("/")
        parsed = urlparse(base_url)
        client = _SafeHTTPClient(max_requests=context.dast_max_requests)

        root_resp = client.request(base_url + "/")
        if root_resp is None:
            return EngineResult(
                engine_id=self.engine_id,
                status=self.status,
                findings=[],
                errors=[f"DAST could not reach {base_url}; static findings preserved."],
            )

        findings: list[Finding] = []
        findings.extend(self._probe_baseline_headers_and_cookies(base_url, parsed.scheme, root_resp))
        findings.extend(self._probe_cors_and_trace(client, base_url))
        findings.extend(self._probe_exposures_and_graphql(client, base_url))
        findings.extend(self._probe_discovered_routes(client, base_url, context))

        notes = [
            f"DAST completed {client.requests_sent}/{client.max_requests} non-destructive probe(s) against {base_url}."
        ]
        return EngineResult(
            engine_id=self.engine_id,
            status=self.status,
            findings=findings,
            notes=notes,
        )
