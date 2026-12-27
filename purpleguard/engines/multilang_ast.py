"""Multi-language AST & Multi-Line Intra-Procedural Taint Engine (JS/TS, Go, Java).

Uses Tree-sitter concrete syntax trees when optional `tree-sitter` + language
grammars are installed (`pip install purpleguard[treesitter]`), and falls back
cleanly to a zero-dependency comment/string-aware statement parser so multi-line
taint analysis works out-of-the-box with Python stdlib only.

Every taint finding populates `Evidence.flow` so SARIF 2.1.0 `codeFlows`
automatically include source -> propagation -> sink traces across JS/TS, Go, and Java.
"""

from __future__ import annotations

from dataclasses import dataclass
import importlib.util
from pathlib import Path
import re
from typing import Any

from purpleguard.models import (
    Evidence,
    Finding,
    FlowStep,
    Location,
    Remediation,
    Severity,
    build_trace,
    compute_fingerprint,
)

JS_TS_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
GO_EXTS = {".go"}
JAVA_EXTS = {".java"}
MULTILANG_AST_EXTS = JS_TS_EXTS | GO_EXTS | JAVA_EXTS

HAS_TREE_SITTER = bool(importlib.util.find_spec("tree_sitter"))
HAS_TREE_SITTER_JS = HAS_TREE_SITTER and bool(importlib.util.find_spec("tree_sitter_javascript"))
HAS_TREE_SITTER_GO = HAS_TREE_SITTER and bool(importlib.util.find_spec("tree_sitter_go"))
HAS_TREE_SITTER_JAVA = HAS_TREE_SITTER and bool(importlib.util.find_spec("tree_sitter_java"))


@dataclass(frozen=True)
class _Stmt:
    line: int
    text: str


@dataclass(frozen=True)
class _LangProfile:
    lang: str
    source_re: re.Pattern[str]
    sanitizer_re: re.Pattern[str]
    assign_re: re.Pattern[str]
    sinks: tuple[tuple[str, str, str, Severity, float, re.Pattern[str], str], ...]


_IDENT_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\b")


def _strip_comments_preserve_lines(source: str) -> str:
    """Strip // and /* */ comments while preserving line numbers and string literals."""
    out: list[str] = []
    n = len(source)
    i = 0
    in_str: str | None = None
    while i < n:
        ch = source[i]
        if in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_stmts_tree_sitter(source: str, lang: str) -> list[_Stmt] | None:
    """Extract statement-level AST nodes via Tree-sitter when optional grammars are installed."""
    try:
        import tree_sitter  # type: ignore[import-not-found]

        if lang == "js" and HAS_TREE_SITTER_JS:
            import tree_sitter_javascript as ts_mod  # type: ignore[import-not-found]
        elif lang == "go" and HAS_TREE_SITTER_GO:
            import tree_sitter_go as ts_mod  # type: ignore[import-not-found]
        elif lang == "java" and HAS_TREE_SITTER_JAVA:
            import tree_sitter_java as ts_mod  # type: ignore[import-not-found]
        else:
            return None

        ts_lang = tree_sitter.Language(ts_mod.language())
        parser = tree_sitter.Parser(ts_lang)
        raw_bytes = source.encode("utf-8", errors="ignore")
        tree = parser.parse(raw_bytes)
        stmt_types = {
            "lexical_declaration",
            "variable_declaration",
            "expression_statement",
            "short_var_declaration",
            "var_declaration",
            "assignment_statement",
            "local_variable_declaration",
            "return_statement",
        }
        stmts: list[_Stmt] = []

        def _walk(node: Any) -> None:
            if node.type in stmt_types:
                text = raw_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="ignore").strip()
                if text:
                    stmts.append(_Stmt(line=node.start_point[0] + 1, text=text))
                return
            for child in node.children:
                _walk(child)

        _walk(tree.root_node)
        return stmts
    except Exception:
        return None


def _extract_stmts_stdlib(source: str) -> list[_Stmt]:
    """Zero-dependency statement extractor preserving 1-based line numbers."""
    cleaned = _strip_comments_preserve_lines(source)
    stmts: list[_Stmt] = []
    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        s = line.strip()
        if not s or s in ("{", "}", "};"):
            continue
        stmts.append(_Stmt(line=lineno, text=s))
    return stmts


# ---------------------------------------------------------------------------
# Language Taint Profiles (JS/TS, Go, Java)
# ---------------------------------------------------------------------------
_JS_PROFILE = _LangProfile(
    lang="js",
    source_re=re.compile(
        r"""\b(?:req\.(?:query|body|params|headers|cookies)|request\.(?:query|body|params)|process\.argv|location\.(?:search|hash|href)|window\.location)\b"""
    ),
    sanitizer_re=re.compile(
        r"""\b(?:path\.basename|DOMPurify\.sanitize|encodeURIComponent|escapeHtml|parseInt|Number|Boolean)\s*\("""
    ),
    assign_re=re.compile(
        r"""^(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(.+?);?$"""
    ),
    sinks=(
        (
            "sast.js.taint.cwe-078.command-injection",
            "Multi-line OS Command Injection via child_process exec (JS/TS)",
            "CWE-78",
            Severity.CRITICAL,
            0.93,
            re.compile(r"""\b(?:exec|execSync)\s*\(\s*([^,)]+)"""),
            "Use execFile()/spawn() with an argument array and shell: false.",
        ),
        (
            "sast.js.taint.cwe-089.sql-injection",
            "Multi-line SQL Injection via tainted query variable (JS/TS)",
            "CWE-89",
            Severity.HIGH,
            0.91,
            re.compile(r"""\.(?:query|execute)\s*\(\s*([^,)]+)"""),
            "Use parameterized queries ($1/? placeholders) with bound parameter arrays.",
        ),
        (
            "sast.js.taint.cwe-022.path-traversal",
            "Multi-line Path Traversal via tainted file path (JS/TS)",
            "CWE-22",
            Severity.HIGH,
            0.88,
            re.compile(r"""(?:\bfs\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync)|res\.sendFile)\s*\(\s*([^,)]+)"""),
            "Sanitize filenames with path.basename() and verify path.resolve() stays inside the base directory.",
        ),
        (
            "sast.js.taint.cwe-079.xss",
            "Multi-line Cross-Site Scripting via tainted HTML sink (JS/TS)",
            "CWE-79",
            Severity.HIGH,
            0.88,
            re.compile(r"""(?:\.(?:innerHTML|outerHTML)\s*=\s*([^;]+)|document\.write\s*\(\s*([^)]+))"""),
            "Use textContent/innerText or sanitize HTML with DOMPurify before rendering.",
        ),
        (
            "sast.js.taint.cwe-094.code-injection",
            "Multi-line Code Injection via eval/Function (JS/TS)",
            "CWE-94",
            Severity.CRITICAL,
            0.95,
            re.compile(r"""\b(?:eval|new\s+Function)\s*\(\s*([^)]+)"""),
            "Avoid eval/Function; use JSON.parse() or a safe parser.",
        ),
        (
            "sast.js.taint.cwe-918.ssrf",
            "Multi-line SSRF via tainted outbound HTTP URL (JS/TS)",
            "CWE-918",
            Severity.HIGH,
            0.86,
            re.compile(r"""\b(?:fetch|axios\.(?:get|post|put|delete|request))\s*\(\s*([^,)]+)"""),
            "Validate URLs against an explicit scheme/host allowlist and block private IP ranges.",
        ),
    ),
)

_GO_PROFILE = _LangProfile(
    lang="go",
    source_re=re.compile(
        r"""\b(?:r\.(?:URL\.Query\(\)\.Get|FormValue|PostFormValue|Header\.Get)|req\.(?:URL\.Query\(\)\.Get|FormValue)|os\.Args)\b"""
    ),
    sanitizer_re=re.compile(
        r"""\b(?:filepath\.Base|strconv\.Atoi|strconv\.ParseInt|html\.EscapeString|url\.QueryEscape)\s*\("""
    ),
    assign_re=re.compile(
        r"""^(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=)\s*(.+)$"""
    ),
    sinks=(
        (
            "sast.go.taint.cwe-078.command-injection",
            "Multi-line OS Command Injection via exec.Command shell (Go)",
            "CWE-78",
            Severity.CRITICAL,
            0.93,
            re.compile(r"""\bexec\.Command(?:Context)?\s*\([^)]*["'](?:sh|bash|/bin/sh|/bin/bash)["']\s*,\s*["']-c["']\s*,\s*([^)]+)"""),
            "Invoke the target binary directly with exec.Command(bin, arg1, arg2) without a shell.",
        ),
        (
            "sast.go.taint.cwe-089.sql-injection",
            "Multi-line SQL Injection via tainted query variable (Go)",
            "CWE-89",
            Severity.HIGH,
            0.91,
            re.compile(r"""\.(?:Query|QueryRow|Exec)(?:Context)?\s*\(\s*([^,)]+)"""),
            "Use parameterized queries ($1/? placeholders) with separate arguments.",
        ),
        (
            "sast.go.taint.cwe-022.path-traversal",
            "Multi-line Path Traversal via tainted file path (Go)",
            "CWE-22",
            Severity.HIGH,
            0.88,
            re.compile(r"""(?:\b(?:os\.ReadFile|os\.Open|ioutil\.ReadFile)\s*\(\s*([^)]+)|\bhttp\.ServeFile\s*\(\s*[^,]+,\s*[^,]+,\s*([^)]+))"""),
            "Use filepath.Base() or verify filepath.Clean() stays within the target root directory.",
        ),
        (
            "sast.go.taint.cwe-918.ssrf",
            "Multi-line SSRF via tainted outbound HTTP URL (Go)",
            "CWE-918",
            Severity.HIGH,
            0.86,
            re.compile(r"""\bhttp\.(?:Get|Post|Head)\s*\(\s*([^,)]+)"""),
            "Validate URLs against an allowlist of schemes/hosts and block private/loopback IPs.",
        ),
    ),
)

_JAVA_PROFILE = _LangProfile(
    lang="java",
    source_re=re.compile(
        r"""\b(?:request|req)\.(?:getParameter|getHeader|getQueryString|getPathInfo)\s*\(|\bargs\s*\["""
    ),
    sanitizer_re=re.compile(
        r"""\b(?:Integer\.parseInt|Long\.parseLong|getCanonicalPath|ESAPI\.encoder)\b|\.normalize\s*\(\s*\)\s*\.startsWith\s*\("""
    ),
    assign_re=re.compile(
        r"""^(?:(?:final\s+)?(?:String|var|Path|File|Object)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?);$"""
    ),
    sinks=(
        (
            "sast.java.taint.cwe-078.command-injection",
            "Multi-line OS Command Injection via Runtime.exec (Java)",
            "CWE-78",
            Severity.CRITICAL,
            0.93,
            re.compile(r"""Runtime\.getRuntime\(\)\.exec\s*\(\s*([^)]+)"""),
            "Use ProcessBuilder with a fixed command and explicit argument list.",
        ),
        (
            "sast.java.taint.cwe-089.sql-injection",
            "Multi-line SQL Injection via tainted query variable (Java)",
            "CWE-89",
            Severity.HIGH,
            0.92,
            re.compile(r"""\.(?:executeQuery|executeUpdate|execute)\s*\(\s*([^,)]+)"""),
            "Use PreparedStatement with ? placeholders and typed parameter setters.",
        ),
        (
            "sast.java.taint.cwe-022.path-traversal",
            "Multi-line Path Traversal via tainted file path (Java)",
            "CWE-22",
            Severity.HIGH,
            0.88,
            re.compile(r"""(?:\bnew\s+(?:FileInputStream|FileOutputStream|FileReader|FileWriter|File)\s*\(\s*([^)]+)|\bFiles\.(?:readAllBytes|readString|newInputStream|write)\s*\(\s*Paths\.get\s*\(\s*([^)]+))"""),
            "Resolve with Path.normalize() or File.getCanonicalPath() and verify containment within the base directory.",
        ),
    ),
)


def _profile_for_suffix(suffix: str) -> _LangProfile | None:
    if suffix in JS_TS_EXTS:
        return _JS_PROFILE
    if suffix in GO_EXTS:
        return _GO_PROFILE
    if suffix in JAVA_EXTS:
        return _JAVA_PROFILE
    return None


def scan_multilang_ast_file(file_path: Path, rel_path: str) -> tuple[list[Finding], str | None]:
    """Run multi-line AST/taint analysis for JS/TS, Go, and Java source files."""
    profile = _profile_for_suffix(file_path.suffix.lower())
    if profile is None:
        return [], None

    try:
        source = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        return [], f"IO error reading {rel_path}: {exc}"

    stmts = _extract_stmts_tree_sitter(source, profile.lang)
    if stmts is None:
        stmts = _extract_stmts_stdlib(source)

    # tainted[var_name] = list of (line, description) flow steps
    tainted: dict[str, list[tuple[int, str]]] = {}
    findings: list[Finding] = []
    seen_keys: set[tuple[str, int]] = set()
    lines = source.splitlines()

    def _snippet(lineno: int) -> str:
        return lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else ""

    for st in stmts:
        # 1. Track assignments: source -> tainted var, tainted var -> propagated var, sanitizer -> untainted
        m_assign = profile.assign_re.match(st.text)
        if m_assign:
            lhs, rhs = m_assign.group(1), m_assign.group(2)
            if profile.sanitizer_re.search(rhs):
                tainted.pop(lhs, None)
            elif profile.source_re.search(rhs):
                tainted[lhs] = [(st.line, f"Untrusted input assigned to '{lhs}'")]
            else:
                rhs_idents = _IDENT_RE.findall(rhs)
                matched_src = next((v for v in rhs_idents if v in tainted), None)
                if matched_src is not None:
                    flow = list(tainted[matched_src])
                    flow.append((st.line, f"Tainted value propagates from '{matched_src}' to '{lhs}'"))
                    tainted[lhs] = flow
                elif re.fullmatch(r"""["'`][^"'`]*["'`]|\d+(?:\.\d+)?|true|false|null|nil""", rhs.strip()):
                    tainted.pop(lhs, None)

        # 2. Check sinks against tainted variables
        for rule_id, title, cwe, severity, confidence, sink_re, remediation in profile.sinks:
            m_sink = sink_re.search(st.text)
            if not m_sink:
                continue
            # Exclude regex `.exec(` on JS command-injection sink
            if rule_id == "sast.js.taint.cwe-078.command-injection" and re.search(
                r"(?:/[gimsuy]*|\b(?:re|regex|regexp|pat|pattern|matcher))\s*\.exec\s*\(",
                st.text,
            ):
                continue
            arg_expr = next((g for g in m_sink.groups() if g), "")
            if not arg_expr or profile.sanitizer_re.search(arg_expr):
                continue
            arg_idents = _IDENT_RE.findall(arg_expr)
            tainted_arg = next((v for v in arg_idents if v in tainted), None)
            if tainted_arg is None:
                continue
            key = (rule_id, st.line)
            if key in seen_keys:
                continue
            seen_keys.add(key)

            trace_steps = build_trace(
                [FlowStep(path=rel_path, line=ln, message=desc) for ln, desc in tainted[tainted_arg]]
                + [
                    FlowStep(
                        path=rel_path,
                        line=st.line,
                        message=f"Tainted '{tainted_arg}' reaches {cwe} sink",
                    )
                ]
            )
            snip = _snippet(st.line)
            fp = compute_fingerprint(rule_id, rel_path, f"{cwe}|{snip}")
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=title,
                    cwe=[cwe],
                    engines=["sast"],
                    severity=severity,
                    confidence=confidence,
                    location=Location(
                        kind="source",
                        path=rel_path,
                        start_line=st.line,
                        end_line=st.line,
                    ),
                    evidence=[
                        Evidence(
                            engine="sast",
                            summary=f"Tainted variable '{tainted_arg}' flows into sink at line {st.line}.",
                            snippet=snip,
                            trace=trace_steps,
                        )
                    ],
                    remediation=Remediation(summary=remediation, rotate_first=False),
                    fingerprint=fp,
                )
            )

    return findings, None
