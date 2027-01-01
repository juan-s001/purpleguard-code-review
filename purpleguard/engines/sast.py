"""SAST Engine — deterministic AST-based static analysis covering 12 core CWE rules."""

from __future__ import annotations

import ast
from pathlib import Path
import re

from purpleguard.engines.cpp_ast import CPP_EXTENSIONS, scan_cpp_ast_file
from purpleguard.engines.multilang_ast import MULTILANG_AST_EXTS, scan_multilang_ast_file
from purpleguard.engines.sast_multilang import scan_multilang_file
from purpleguard.engines.taint import analyze_interprocedural_taint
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

_SQL_KEYWORDS = ("select ", "insert ", "update ", "delete ", "drop ", "union ", "where ")
_SECURITY_NAME_HINTS = (
    "token",
    "secret",
    "password",
    "passwd",
    "apikey",
    "api_key",
    "nonce",
    "otp",
    "session",
    "csrf",
    "auth",
    "key",
)
_HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "options", "request"}


def _is_string_literal(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _is_dynamic_expr(node: ast.AST) -> bool:
    """Return True if an expression is not a pure constant literal."""
    if isinstance(node, ast.Constant):
        return False
    if isinstance(node, (ast.List, ast.Tuple)):
        return any(_is_dynamic_expr(elt) for elt in node.elts)
    return True


def _is_dynamic_string_construction(node: ast.AST) -> bool:
    """Return True if node builds a string dynamically via f-string, +, %, or .format()."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format":
            return True
    return False


def _contains_sql_keyword(node: ast.AST) -> bool:
    raw = ast.unparse(node).lower()
    return any(kw in raw for kw in _SQL_KEYWORDS)


def _attr_chain(node: ast.AST) -> str:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _kwarg_value(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_const_bool(node: ast.AST | None, expected: bool) -> bool:
    return isinstance(node, ast.Constant) and node.value is expected


class _PythonSASTVisitor(ast.NodeVisitor):
    def __init__(
        self,
        rel_path: str,
        source_lines: list[str],
        *,
        extra_sql_sinks: set[str] | None = None,
        extra_path_sanitizers: set[str] | None = None,
    ) -> None:
        self.rel_path = rel_path
        self.source_lines = source_lines
        self.extra_sql_sinks = extra_sql_sinks or set()
        self.extra_path_sanitizers = extra_path_sanitizers or set()
        self.findings: list[Finding] = []
        self._func_stack: list[str] = []
        self._imports: dict[str, str] = {}
        self._dynamic_sql_vars: set[str] = set()
        self._unsafe_path_vars: set[str] = set()
        self._sanitized_path_vars: set[str] = set()
        self._dynamic_url_vars: set[str] = set()
        self._static_const_vars: set[str] = set()
        self._shlex_quoted_vars: set[str] = set()

    @property
    def _current_symbol(self) -> str | None:
        return self._func_stack[-1] if self._func_stack else None

    def _snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.source_lines):
            return self.source_lines[lineno - 1].strip()
        return ""

    def _add(
        self,
        *,
        rule_id: str,
        title: str,
        cwe: str,
        severity: Severity,
        confidence: float,
        node: ast.AST,
        summary: str,
        remediation: str,
    ) -> None:
        lineno = getattr(node, "lineno", 1)
        end_lineno = getattr(node, "end_lineno", lineno)
        snippet = self._snippet(lineno)
        anchor = f"{self._current_symbol or '<module>'}|{snippet}"
        fp = compute_fingerprint(rule_id, self.rel_path, anchor)
        self.findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                cwe=[cwe],
                engines=["sast"],
                severity=severity,
                confidence=confidence,
                location=Location(
                    kind="source",
                    path=self.rel_path,
                    start_line=lineno,
                    end_line=end_lineno,
                    symbol=self._current_symbol,
                ),
                evidence=[
                    Evidence(
                        engine="sast",
                        summary=summary,
                        snippet=snippet,
                    )
                ],
                remediation=Remediation(summary=remediation, rotate_first=False),
                fingerprint=fp,
            )
        )

    def _resolve_call_name(self, func: ast.AST) -> str:
        chain = _attr_chain(func)
        if not chain:
            return ""
        head, *rest = chain.split(".")
        resolved_head = self._imports.get(head, head)
        return ".".join([resolved_head, *rest])

    def _is_shell_sanitized(self, node: ast.AST) -> bool:
        """Return True if all dynamic components of a shell command expression are sanitized via shlex.quote/join or static."""
        if _is_string_literal(node):
            return True
        if isinstance(node, ast.Name):
            return node.id in self._static_const_vars or node.id in self._shlex_quoted_vars
        if isinstance(node, ast.Call):
            resolved = self._resolve_call_name(node.func)
            if resolved in ("shlex.quote", "shlex.join"):
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
                return (
                    self._is_shell_sanitized(node.func.value)
                    and all(self._is_shell_sanitized(a) for a in node.args)
                    and all(self._is_shell_sanitized(kw.value) for kw in node.keywords)
                )
            return False
        if isinstance(node, ast.JoinedStr):
            return all(
                _is_string_literal(v)
                or (isinstance(v, ast.FormattedValue) and self._is_shell_sanitized(v.value))
                for v in node.values
            )
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Add):
                return self._is_shell_sanitized(node.left) and self._is_shell_sanitized(node.right)
            if isinstance(node.op, ast.Mod):
                if not self._is_shell_sanitized(node.left):
                    return False
                if isinstance(node.right, ast.Tuple):
                    return all(self._is_shell_sanitized(el) for el in node.right.elts)
                if isinstance(node.right, ast.Dict):
                    return all(self._is_shell_sanitized(v) for v in node.right.values)
                return self._is_shell_sanitized(node.right)
        return False

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self._imports[alias.asname] = alias.name
            else:
                root_name = alias.name.split(".")[0]
                self._imports[root_name] = root_name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            bound = alias.asname or alias.name
            self._imports[bound] = f"{mod}.{alias.name}" if mod else alias.name
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._func_stack.append(node.name)
        saved_sql = set(self._dynamic_sql_vars)
        saved_path = set(self._unsafe_path_vars)
        saved_sanitized = set(self._sanitized_path_vars)
        saved_url = set(self._dynamic_url_vars)
        saved_const = set(self._static_const_vars)
        saved_shlex = set(self._shlex_quoted_vars)
        self.generic_visit(node)
        self._dynamic_sql_vars = saved_sql
        self._unsafe_path_vars = saved_path
        self._sanitized_path_vars = saved_sanitized
        self._dynamic_url_vars = saved_url
        self._static_const_vars = saved_const
        self._shlex_quoted_vars = saved_shlex
        self._func_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.visit_FunctionDef(node)  # type: ignore[arg-type]

    def visit_Assign(self, node: ast.Assign) -> None:
        target_names = [t.id for t in node.targets if isinstance(t, ast.Name)]

        # Track static constants
        if _is_string_literal(node.value):
            for name in target_names:
                self._static_const_vars.add(name)
                self._dynamic_sql_vars.discard(name)
                self._unsafe_path_vars.discard(name)
                self._dynamic_url_vars.discard(name)
                self._shlex_quoted_vars.discard(name)
        elif self._is_shell_sanitized(node.value):
            for name in target_names:
                self._shlex_quoted_vars.add(name)
        else:
            for name in target_names:
                self._shlex_quoted_vars.discard(name)

        # Track dynamic SQL string variables
        if _is_dynamic_string_construction(node.value) and _contains_sql_keyword(node.value):
            for name in target_names:
                self._dynamic_sql_vars.add(name)

        # Track dynamic URL variables
        if _is_dynamic_string_construction(node.value):
            raw = ast.unparse(node.value).lower()
            if "http://" in raw or "https://" in raw:
                for name in target_names:
                    self._dynamic_url_vars.add(name)

        # Track path construction vs sanitization
        if isinstance(node.value, ast.Call):
            resolved = self._resolve_call_name(node.value.func)
            if (
                resolved in ("os.path.basename", "os.path.realpath", "os.path.abspath")
                or resolved in self.extra_path_sanitizers
            ):
                for name in target_names:
                    self._sanitized_path_vars.add(name)
                    self._unsafe_path_vars.discard(name)
            elif resolved == "os.path.join":
                has_dynamic_arg = any(
                    _is_dynamic_expr(a)
                    and not (isinstance(a, ast.Name) and a.id in self._sanitized_path_vars)
                    and not (isinstance(a, ast.Name) and a.id in self._static_const_vars)
                    for a in node.value.args[1:]
                )
                if has_dynamic_arg:
                    for name in target_names:
                        self._unsafe_path_vars.add(name)

        # Rule 12: CWE-489 Debug mode enabled at module level (DEBUG = True)
        if not self._func_stack and _is_const_bool(node.value, True):
            for name in target_names:
                if name == "DEBUG":
                    self._add(
                        rule_id="sast.cwe-489.debug-enabled",
                        title="Debug mode enabled in configuration",
                        cwe="CWE-489",
                        severity=Severity.MEDIUM,
                        confidence=0.90,
                        node=node,
                        summary="DEBUG = True exposes stack traces and internal application state.",
                        remediation="Disable DEBUG in production or load from a safe environment default (False).",
                    )

        # Rule 8: CWE-330 Weak randomness assigned to security-sensitive variable
        if isinstance(node.value, ast.Call):
            resolved = self._resolve_call_name(node.value.func)
            if resolved in (
                "random.random",
                "random.randint",
                "random.randrange",
                "random.choice",
                "random.choices",
                "random.getrandbits",
            ):
                fn_hint = (self._current_symbol or "").lower()
                name_match = any(
                    hint in t.lower() for t in target_names for hint in _SECURITY_NAME_HINTS
                )
                fn_match = any(hint in fn_hint for hint in _SECURITY_NAME_HINTS)
                if name_match or fn_match:
                    self._add(
                        rule_id="sast.cwe-330.weak-randomness",
                        title="Non-cryptographic RNG used for security-sensitive value",
                        cwe="CWE-330",
                        severity=Severity.MEDIUM,
                        confidence=0.88,
                        node=node,
                        summary=f"'{resolved}' is predictable and unsuitable for tokens, keys, or secrets.",
                        remediation="Use Python's 'secrets' module (e.g., secrets.token_urlsafe or secrets.choice).",
                    )

        self.generic_visit(node)

    def _check_sql_injection(self, node: ast.Call, resolved: str, attr_name: str) -> None:
        if not ((attr_name in ("execute", "executemany") or resolved in self.extra_sql_sinks) and node.args):
            return
        query_arg = node.args[0]
        if _is_dynamic_string_construction(query_arg) and _contains_sql_keyword(query_arg):
            self._add(
                rule_id="sast.cwe-089.sql-injection",
                title="SQL Injection via dynamic query construction",
                cwe="CWE-89",
                severity=Severity.HIGH,
                confidence=0.92,
                node=node,
                summary="Dynamic string interpolation/concatenation passed directly to SQL execute().",
                remediation="Use parameterized queries (bind variables) instead of string formatting.",
            )
        elif isinstance(query_arg, ast.Name) and query_arg.id in self._dynamic_sql_vars:
            self._add(
                rule_id="sast.cwe-089.sql-injection",
                title="SQL Injection via dynamic query variable",
                cwe="CWE-89",
                severity=Severity.HIGH,
                confidence=0.90,
                node=node,
                summary=f"Dynamically constructed SQL string '{query_arg.id}' passed to execute().",
                remediation="Use parameterized queries (bind variables) instead of string formatting.",
            )

    def _check_command_injection(self, node: ast.Call, resolved: str, attr_name: str) -> None:
        if resolved in ("os.system", "os.popen"):
            if node.args and _is_dynamic_expr(node.args[0]) and not self._is_shell_sanitized(node.args[0]):
                self._add(
                    rule_id="sast.cwe-078.command-injection",
                    title="OS Command Injection via shell invocation",
                    cwe="CWE-78",
                    severity=Severity.CRITICAL,
                    confidence=0.92,
                    node=node,
                    summary=f"Dynamic command passed to {resolved}().",
                    remediation="Use subprocess.run() with a list of arguments and shell=False.",
                )
            return
        if resolved in (
            "subprocess.run",
            "subprocess.Popen",
            "subprocess.call",
            "subprocess.check_output",
            "subprocess.check_call",
        ):
            shell_kw = _kwarg_value(node, "shell")
            if (
                _is_const_bool(shell_kw, True)
                and node.args
                and _is_dynamic_expr(node.args[0])
                and not self._is_shell_sanitized(node.args[0])
            ):
                self._add(
                    rule_id="sast.cwe-078.command-injection",
                    title="OS Command Injection via subprocess shell=True",
                    cwe="CWE-78",
                    severity=Severity.CRITICAL,
                    confidence=0.93,
                    node=node,
                    summary=f"Dynamic command passed to {resolved}() with shell=True.",
                    remediation="Pass an argument list and set shell=False.",
                )

    def _check_xss(self, node: ast.Call, resolved: str, attr_name: str) -> None:
        is_xss_sink = (
            resolved.endswith(".mark_safe")
            or resolved in ("mark_safe", "Markup", "markupsafe.Markup", "flask.render_template_string", "render_template_string")
            or attr_name in ("mark_safe", "render_template_string")
        )
        if not (is_xss_sink and node.args and _is_dynamic_expr(node.args[0])):
            return
        if isinstance(node.args[0], ast.Name) and node.args[0].id in self._static_const_vars:
            return
        self._add(
            rule_id="sast.cwe-079.xss",
            title="Cross-Site Scripting via unescaped HTML/template sink",
            cwe="CWE-79",
            severity=Severity.HIGH,
            confidence=0.88,
            node=node,
            summary=f"Dynamic input passed into unescaped HTML/template sink '{resolved or attr_name}'.",
            remediation="Use auto-escaping templates and pass user data as template variables.",
        )

    def _check_path_traversal(self, node: ast.Call, resolved: str, attr_name: str) -> None:
        if resolved != "open" or not node.args:
            return
        path_arg = node.args[0]
        is_unsafe_join = isinstance(path_arg, ast.Name) and path_arg.id in self._unsafe_path_vars
        is_unsafe_inline = _is_dynamic_string_construction(path_arg)
        is_unsafe_call = (
            isinstance(path_arg, ast.Call)
            and self._resolve_call_name(path_arg.func) == "os.path.join"
            and any(_is_dynamic_expr(a) for a in path_arg.args[1:])
        )
        if is_unsafe_join or is_unsafe_inline or is_unsafe_call:
            self._add(
                rule_id="sast.cwe-022.path-traversal",
                title="Path Traversal via unsanitized file path",
                cwe="CWE-22",
                severity=Severity.HIGH,
                confidence=0.86,
                node=node,
                summary="Dynamic file path passed to open() without basename/root containment check.",
                remediation="Sanitize filenames with os.path.basename() and verify the resolved path stays inside the base directory.",
            )

    def _check_code_injection(self, node: ast.Call, resolved: str, attr_name: str) -> None:
        if resolved in ("eval", "exec") and node.args and _is_dynamic_expr(node.args[0]):
            self._add(
                rule_id="sast.cwe-094.code-injection",
                title="Arbitrary Code Injection via eval/exec",
                cwe="CWE-94",
                severity=Severity.CRITICAL,
                confidence=0.95,
                node=node,
                summary=f"Dynamic input passed to {resolved}().",
                remediation="Avoid eval/exec; use ast.literal_eval() for literals or an explicit parser.",
            )

    def _check_deserialization(self, node: ast.Call, resolved: str, attr_name: str) -> None:
        if resolved in ("pickle.loads", "pickle.load", "marshal.loads", "marshal.load"):
            self._add(
                rule_id="sast.cwe-502.insecure-deserialization",
                title="Insecure Deserialization via pickle/marshal",
                cwe="CWE-502",
                severity=Severity.CRITICAL,
                confidence=0.93,
                node=node,
                summary=f"{resolved}() can execute arbitrary code on untrusted input.",
                remediation="Use safe data formats such as JSON (json.loads) instead of pickle/marshal.",
            )
            return
        if resolved == "yaml.load":
            loader_kw = _kwarg_value(node, "Loader")
            loader_name = self._resolve_call_name(loader_kw) if loader_kw is not None else ""
            if loader_name not in ("yaml.SafeLoader", "yaml.CSafeLoader", "SafeLoader", "CSafeLoader"):
                self._add(
                    rule_id="sast.cwe-502.insecure-deserialization",
                    title="Insecure YAML Deserialization without SafeLoader",
                    cwe="CWE-502",
                    severity=Severity.CRITICAL,
                    confidence=0.94,
                    node=node,
                    summary="yaml.load() called without SafeLoader allows arbitrary object instantiation.",
                    remediation="Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
                )

    def _check_weak_crypto(self, node: ast.Call, resolved: str, attr_name: str) -> None:
        if resolved in ("hashlib.md5", "hashlib.sha1"):
            used_for_sec = _kwarg_value(node, "usedforsecurity")
            if not _is_const_bool(used_for_sec, False):
                self._add(
                    rule_id="sast.cwe-327.weak-crypto",
                    title=f"Weak cryptographic hash algorithm ({resolved})",
                    cwe="CWE-327",
                    severity=Severity.MEDIUM,
                    confidence=0.88,
                    node=node,
                    summary=f"{resolved}() is cryptographically broken for integrity or password hashing.",
                    remediation="Use SHA-256/SHA-3 for integrity, or Argon2/scrypt/PBKDF2 for passwords (or set usedforsecurity=False for non-security checksums).",
                )

    def _check_cert_validation(self, node: ast.Call, resolved: str, attr_name: str) -> None:
        if resolved == "ssl._create_unverified_context":
            self._add(
                rule_id="sast.cwe-295.improper-cert-validation",
                title="TLS certificate validation disabled",
                cwe="CWE-295",
                severity=Severity.HIGH,
                confidence=0.95,
                node=node,
                summary="ssl._create_unverified_context() disables TLS certificate verification.",
                remediation="Use ssl.create_default_context() with valid CA certificates.",
            )
            return
        if resolved.startswith(("requests.", "httpx.")) and attr_name in _HTTP_METHODS:
            verify_kw = _kwarg_value(node, "verify")
            if _is_const_bool(verify_kw, False):
                self._add(
                    rule_id="sast.cwe-295.improper-cert-validation",
                    title="TLS certificate verification disabled (verify=False)",
                    cwe="CWE-295",
                    severity=Severity.HIGH,
                    confidence=0.95,
                    node=node,
                    summary=f"{resolved}() called with verify=False, enabling MITM attacks.",
                    remediation="Remove verify=False or supply a trusted CA bundle path.",
                )

    def _check_xxe(self, node: ast.Call, resolved: str, attr_name: str) -> None:
        if resolved in (
            "xml.etree.ElementTree.fromstring",
            "xml.etree.ElementTree.parse",
            "xml.dom.minidom.parseString",
            "xml.dom.minidom.parse",
            "xml.sax.parseString",
            "xml.sax.parse",
        ):
            self._add(
                rule_id="sast.cwe-611.xxe",
                title="Unsafe XML parser vulnerable to XML attacks (XXE/billion laughs)",
                cwe="CWE-611",
                severity=Severity.HIGH,
                confidence=0.88,
                node=node,
                summary=f"{resolved}() uses stdlib XML parsing without entity expansion defenses.",
                remediation="Use defusedxml (e.g., defusedxml.ElementTree) when parsing untrusted XML.",
            )
            return
        if resolved == "lxml.etree.XMLParser":
            resolve_ent = _kwarg_value(node, "resolve_entities")
            if _is_const_bool(resolve_ent, True):
                self._add(
                    rule_id="sast.cwe-611.xxe",
                    title="lxml XMLParser enables external entity resolution",
                    cwe="CWE-611",
                    severity=Severity.HIGH,
                    confidence=0.94,
                    node=node,
                    summary="lxml.etree.XMLParser(resolve_entities=True) enables XXE attacks.",
                    remediation="Set resolve_entities=False and no_network=True on XMLParser.",
                )

    def _check_ssrf(self, node: ast.Call, resolved: str, attr_name: str) -> None:
        is_http_call = (
            (resolved.startswith(("requests.", "httpx.")) and attr_name in _HTTP_METHODS)
            or resolved == "urllib.request.urlopen"
        )
        if not is_http_call:
            return
        url_arg = node.args[0] if node.args else _kwarg_value(node, "url")
        if url_arg is None or not _is_dynamic_expr(url_arg):
            return
        if isinstance(url_arg, ast.Name) and url_arg.id in self._static_const_vars:
            return
        self._add(
            rule_id="sast.cwe-918.ssrf",
            title="Potential Server-Side Request Forgery (SSRF)",
            cwe="CWE-918",
            severity=Severity.HIGH,
            confidence=0.84,
            node=node,
            summary=f"Dynamic URL passed to outbound HTTP call {resolved}().",
            remediation="Validate target URLs against an explicit allowlist of schemes and hosts, and block private/link-local IP ranges.",
        )

    def _check_debug_enabled(self, node: ast.Call, resolved: str, attr_name: str) -> None:
        if attr_name == "run" and _is_const_bool(_kwarg_value(node, "debug"), True):
            self._add(
                rule_id="sast.cwe-489.debug-enabled",
                title="Web server launched with debug=True",
                cwe="CWE-489",
                severity=Severity.MEDIUM,
                confidence=0.92,
                node=node,
                summary="app.run(debug=True) enables interactive debugger / arbitrary code execution if exposed.",
                remediation="Set debug=False in production and run behind a production WSGI/ASGI server.",
            )

    def _check_zipslip(self, node: ast.Call, resolved: str, attr_name: str) -> None:
        if attr_name == "extractall":
            if _kwarg_value(node, "filter") is None and _kwarg_value(node, "members") is None:
                self._add(
                    rule_id="sast.cwe-022.zipslip",
                    title="Unsafe archive extraction (ZipSlip) via extractall()",
                    cwe="CWE-22",
                    severity=Severity.HIGH,
                    confidence=0.88,
                    node=node,
                    summary="extractall() without a safe filter/member validation allows path traversal outside target directory.",
                    remediation="Pass filter='data' (Python 3.12+ tarfile) or validate every archive member's resolved path before extraction.",
                )

    def _check_jwt_no_verify(self, node: ast.Call, resolved: str, attr_name: str) -> None:
        if not (resolved in ("jwt.decode", "jose.jwt.decode") or (attr_name == "decode" and "jwt" in resolved.lower())):
            return
        disabled_verify = _is_const_bool(_kwarg_value(node, "verify"), False)
        options_kw = _kwarg_value(node, "options")
        if isinstance(options_kw, ast.Dict):
            for k, v in zip(options_kw.keys, options_kw.values, strict=False):
                if isinstance(k, ast.Constant) and k.value == "verify_signature" and _is_const_bool(v, False):
                    disabled_verify = True
        algs_kw = _kwarg_value(node, "algorithms")
        has_none_alg = isinstance(algs_kw, (ast.List, ast.Tuple)) and any(
            isinstance(elt, ast.Constant) and isinstance(elt.value, str) and elt.value.lower() == "none"
            for elt in algs_kw.elts
        )
        if disabled_verify or has_none_alg:
            self._add(
                rule_id="sast.cwe-347.jwt-no-verify",
                title="JWT signature verification disabled or 'none' algorithm permitted",
                cwe="CWE-347",
                severity=Severity.CRITICAL,
                confidence=0.95,
                node=node,
                summary="JWT token decoded without signature verification allows forged authentication tokens.",
                remediation="Always verify JWT signatures using an explicit strong algorithm allowlist (e.g., HS256, RS256).",
            )

    def _check_http_missing_timeout(self, node: ast.Call, resolved: str, attr_name: str) -> None:
        if resolved in (
            "requests.get",
            "requests.post",
            "requests.put",
            "requests.delete",
            "requests.patch",
            "requests.head",
            "requests.request",
        ) and _kwarg_value(node, "timeout") is None:
            self._add(
                rule_id="sast.cwe-400.http-missing-timeout",
                title="Outbound HTTP call missing explicit timeout",
                cwe="CWE-400",
                severity=Severity.LOW,
                confidence=0.88,
                node=node,
                summary=f"{resolved}() without timeout= can hang indefinitely and exhaust worker threads.",
                remediation="Pass an explicit timeout (e.g., timeout=(3.05, 10)).",
            )

    _CALL_RULES = (
        _check_sql_injection,
        _check_command_injection,
        _check_xss,
        _check_path_traversal,
        _check_code_injection,
        _check_deserialization,
        _check_weak_crypto,
        _check_cert_validation,
        _check_xxe,
        _check_ssrf,
        _check_debug_enabled,
        _check_zipslip,
        _check_jwt_no_verify,
        _check_http_missing_timeout,
    )

    def visit_Call(self, node: ast.Call) -> None:
        resolved = self._resolve_call_name(node.func)
        attr_name = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        for rule in self._CALL_RULES:
            rule(self, node, resolved, attr_name)
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        # Hygiene Rule 16 (LOW): CWE-703 bare `except: pass` or broad `except Exception: pass`
        is_broad = node.type is None or (isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException"))
        if is_broad and len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
            self._add(
                rule_id="sast.cwe-703.bare-except-pass",
                title="Overly broad exception silently swallowed (except: pass)",
                cwe="CWE-703",
                severity=Severity.LOW,
                confidence=0.82,
                node=node,
                summary="Swallowing broad exceptions with `pass` hides runtime failures and security errors.",
                remediation="Catch specific exception types and log or handle the error explicitly.",
            )
        self.generic_visit(node)

    def visit_Assert(self, node: ast.Assert) -> None:
        # Hygiene Rule 17 (INFO): CWE-617 assert used outside test modules
        norm = self.rel_path.replace("\\", "/").lower()
        name = norm.rsplit("/", 1)[-1]
        is_test_file = (
            norm.startswith("tests/")
            or "/tests/" in norm
            or name.startswith("test_")
            or name.endswith("_test.py")
        )
        if not is_test_file:
            self._add(
                rule_id="sast.cwe-617.assert-in-code",
                title="Assertion used in non-test code (stripped under python -O)",
                cwe="CWE-617",
                severity=Severity.INFO,
                confidence=0.78,
                node=node,
                summary="Python `assert` statements are disabled when running with `-O`; never rely on them for validation or security checks.",
                remediation="Replace runtime checks with explicit `if not ...: raise ValueError(...)`.",
            )
        self.generic_visit(node)


class SASTEngine(SecurityEngine):
    engine_id = "sast"
    status = EngineStatus.READY
    description = "Static Application Security Testing (Python AST + taint, C/C++ AST + memory safety, JS/TS, Go, Java)"

    def run(self, context: ScanContext) -> EngineResult:
        findings: list[Finding] = []
        errors: list[str] = []
        parsed_python: list[tuple[str, ast.AST, list[str]]] = []
        root = context.target.resolve()

        for file_path in context.files:
            rel_path = (
                file_path.name
                if root.is_file()
                else file_path.resolve().relative_to(root).as_posix()
            )
            suffix = file_path.suffix.lower()
            if suffix != ".py":
                ast_covered: set[tuple[str | None, int | None, str]] = set()
                if suffix in CPP_EXTENSIONS:
                    cpp_findings, cpp_err = scan_cpp_ast_file(file_path, rel_path)
                    findings.extend(cpp_findings)
                    if cpp_err:
                        errors.append(cpp_err)
                    for cf in cpp_findings:
                        for cwe in cf.cwe:
                            ast_covered.add((cf.location.path, cf.location.start_line, cwe))
                elif suffix in MULTILANG_AST_EXTS:
                    ast_findings, ast_err = scan_multilang_ast_file(file_path, rel_path)
                    findings.extend(ast_findings)
                    if ast_err:
                        errors.append(ast_err)
                    for af in ast_findings:
                        for cwe in af.cwe:
                            ast_covered.add((af.location.path, af.location.start_line, cwe))

                ml_findings, ml_err = scan_multilang_file(file_path, rel_path)
                has_cpp_fn_body = (
                    suffix in CPP_EXTENSIONS
                    and "{" in file_path.read_text(encoding="utf-8", errors="ignore")
                )
                for mf in ml_findings:
                    # cpp_ast handles CWE-134 and constant-literal CWE-120 inside function bodies
                    if has_cpp_fn_body and mf.rule_id in (
                        "sast.c.cwe-134.format-string",
                        "sast.c.cwe-120.buffer-overflow",
                    ):
                        continue
                    # Deduplicate against C/C++ AST findings on the same (path, line, CWE)
                    if any((mf.location.path, mf.location.start_line, cwe) in ast_covered for cwe in mf.cwe):
                        continue
                    findings.append(mf)
                if ml_err:
                    errors.append(ml_err)
                continue
            try:
                source = file_path.read_text(encoding="utf-8", errors="ignore")
                tree = ast.parse(source, filename=rel_path)
            except SyntaxError as exc:
                errors.append(f"SyntaxError parsing {rel_path}: {exc.msg}")
                continue
            except OSError as exc:
                errors.append(f"IO error reading {rel_path}: {exc}")
                continue

            lines = source.splitlines()
            parsed_python.append((rel_path, tree, lines))
            visitor = _PythonSASTVisitor(
                rel_path=rel_path,
                source_lines=lines,
                extra_sql_sinks=context.extra_sql_sinks,
                extra_path_sanitizers=context.extra_path_sanitizers,
            )
            visitor.visit(tree)
            findings.extend(visitor.findings)

        if context.taint_enabled and parsed_python:
            taint_findings = analyze_interprocedural_taint(
                parsed_python,
                max_call_depth=context.taint_max_call_depth,
                max_nodes=context.taint_max_nodes,
                extra_sql_sinks=context.extra_sql_sinks,
                extra_path_sanitizers=context.extra_path_sanitizers,
            )
            findings.extend(taint_findings)

        if context.custom_sast_rules:
            findings.extend(self._run_custom_rules(context, root, errors))

        return EngineResult(
            engine_id=self.engine_id,
            status=self.status,
            findings=findings,
            errors=errors,
        )

    def _run_custom_rules(
        self, context: ScanContext, root: Path, errors: list[str]
    ) -> list[Finding]:
        out: list[Finding] = []
        compiled: list[tuple[object, re.Pattern[str], re.Pattern[str] | None]] = []
        for rule in context.custom_sast_rules:
            try:
                pat = re.compile(rule.pattern)
                excl = re.compile(rule.exclude_pattern) if rule.exclude_pattern else None
                compiled.append((rule, pat, excl))
            except re.error as exc:
                errors.append(f"Invalid regex in custom SAST rule '{rule.rule_id}': {exc}")

        if not compiled:
            return out

        for file_path in context.files:
            ext = file_path.suffix.lower().lstrip(".")
            rel_path = (
                file_path.name
                if root.is_file()
                else file_path.resolve().relative_to(root).as_posix()
            )
            try:
                lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue

            for rule, pat, excl in compiled:
                if rule.languages and ext not in rule.languages:  # type: ignore[attr-defined]
                    continue
                for lineno, line in enumerate(lines, start=1):
                    code = line.strip()
                    if not code:
                        continue
                    if excl and excl.search(code):
                        continue
                    if pat.search(code):
                        fp = compute_fingerprint(rule.rule_id, rel_path, code)  # type: ignore[attr-defined]
                        out.append(
                            Finding(
                                rule_id=rule.rule_id,  # type: ignore[attr-defined]
                                title=rule.title,  # type: ignore[attr-defined]
                                cwe=[rule.cwe],  # type: ignore[attr-defined]
                                engines=["sast"],
                                severity=rule.severity,  # type: ignore[attr-defined]
                                confidence=rule.confidence,  # type: ignore[attr-defined]
                                location=Location(
                                    kind="source",
                                    path=rel_path,
                                    start_line=lineno,
                                    end_line=lineno,
                                ),
                                evidence=[
                                    Evidence(
                                        engine="sast",
                                        summary=rule.summary,  # type: ignore[attr-defined]
                                        snippet=code,
                                    )
                                ],
                                remediation=Remediation(
                                    summary=rule.remediation,  # type: ignore[attr-defined]
                                    rotate_first=False,
                                ),
                                fingerprint=fp,
                            )
                        )
        return out
