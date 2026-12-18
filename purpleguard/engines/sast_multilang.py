"""Multi-language deterministic SAST analyzers (JavaScript/TypeScript, Go, Java, C/C++)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re

from purpleguard.models import (
    Evidence,
    Finding,
    Location,
    Remediation,
    Severity,
    compute_fingerprint,
)

JS_TS_EXTENSIONS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
GO_EXTENSIONS = {".go"}
JAVA_EXTENSIONS = {".java"}
C_CPP_EXTENSIONS = {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"}


@dataclass(frozen=True)
class _LineRule:
    rule_id: str
    title: str
    cwe: str
    severity: Severity
    confidence: float
    pattern: re.Pattern[str]
    summary: str
    remediation: str
    exclude_line_pattern: re.Pattern[str] | None = None
    exclude_file_pattern: re.Pattern[str] | None = None
    require_line_pattern: re.Pattern[str] | None = None


def _strip_c_style_comments(line: str) -> str:
    """Remove trailing // comments outside string literals (heuristic)."""
    in_single = False
    in_double = False
    in_backtick = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and (in_single or in_double or in_backtick):
            i += 2
            continue
        if ch == "'" and not in_double and not in_backtick:
            in_single = not in_single
        elif ch == '"' and not in_single and not in_backtick:
            in_double = not in_double
        elif ch == "`" and not in_single and not in_double:
            in_backtick = not in_backtick
        elif (
            ch == "/"
            and i + 1 < len(line)
            and line[i + 1] == "/"
            and not in_single
            and not in_double
            and not in_backtick
        ):
            return line[:i]
        i += 1
    return line


def _run_line_rules(
    *,
    rel_path: str,
    source: str,
    rules: tuple[_LineRule, ...],
) -> list[Finding]:
    findings: list[Finding] = []
    lines = source.splitlines()
    in_block_comment = False

    for lineno, raw_line in enumerate(lines, start=1):
        line = raw_line
        if in_block_comment:
            if "*/" in line:
                line = line.split("*/", 1)[1]
                in_block_comment = False
            else:
                continue
        if "/*" in line:
            before, after = line.split("/*", 1)
            if "*/" in after:
                line = before + after.split("*/", 1)[1]
            else:
                line = before
                in_block_comment = True

        code = _strip_c_style_comments(line).strip()
        if not code:
            continue

        for rule in rules:
            if rule.exclude_file_pattern and rule.exclude_file_pattern.search(source):
                continue
            if rule.exclude_line_pattern and rule.exclude_line_pattern.search(code):
                continue
            if rule.require_line_pattern and not rule.require_line_pattern.search(code):
                continue
            if rule.pattern.search(code):
                fp = compute_fingerprint(rule.rule_id, rel_path, code)
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        cwe=[rule.cwe],
                        engines=["sast"],
                        severity=rule.severity,
                        confidence=rule.confidence,
                        location=Location(
                            kind="source",
                            path=rel_path,
                            start_line=lineno,
                            end_line=lineno,
                        ),
                        evidence=[
                            Evidence(
                                engine="sast",
                                summary=rule.summary,
                                snippet=code,
                            )
                        ],
                        remediation=Remediation(summary=rule.remediation, rotate_first=False),
                        fingerprint=fp,
                    )
                )
    return findings


# ---------------------------------------------------------------------------
# JavaScript / TypeScript Rules
# ---------------------------------------------------------------------------
_JS_TS_RULES: tuple[_LineRule, ...] = (
    _LineRule(
        rule_id="sast.js.cwe-089.sql-injection",
        title="SQL Injection via dynamic query construction (JS/TS)",
        cwe="CWE-89",
        severity=Severity.HIGH,
        confidence=0.90,
        pattern=re.compile(
            r"""\.(?:query|execute)\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|["'][^"']*["']\s*\+)""",
            re.IGNORECASE,
        ),
        require_line_pattern=re.compile(r"(?i)\b(?:select|insert|update|delete|drop|where)\b"),
        summary="Interpolated template literal or string concatenation passed to SQL query/execute.",
        remediation="Use parameterized queries (e.g., $1/? placeholders with bound parameter arrays).",
    ),
    _LineRule(
        rule_id="sast.js.cwe-078.command-injection",
        title="OS Command Injection via child_process exec (JS/TS)",
        cwe="CWE-78",
        severity=Severity.CRITICAL,
        confidence=0.92,
        pattern=re.compile(
            r"""\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|["'][^"']*["']\s*\+[^,)]+|[^"'`\s),][^,)]*\+|(?![`"'])[a-zA-Z_$][\w$.]*\s*[,)])"""
        ),
        exclude_line_pattern=re.compile(
            r"\bexecFile(?:Sync)?\b|(?:/[gimsuy]*|\b(?:re|regex|regexp|pat|pattern|matcher))\s*\.exec\s*\("
        ),
        summary="Dynamic command string passed to shell-invoking exec()/execSync().",
        remediation="Use execFile()/spawn() with an argument array and shell: false.",
    ),
    _LineRule(
        rule_id="sast.js.cwe-079.xss",
        title="Cross-Site Scripting via unsafe DOM/HTML sink (JS/TS)",
        cwe="CWE-79",
        severity=Severity.HIGH,
        confidence=0.88,
        pattern=re.compile(
            r"""(?:\.(?:innerHTML|outerHTML)\s*=\s*(?!["'][^"'`]*["']\s*;?$)(?!`[^$`]*`\s*;?$)\S+|document\.write\s*\(\s*(?!["'][^"'`]*["']\s*\))|dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*(?!["'][^"'`]*["']))"""
        ),
        summary="Dynamic content written to an unescaped HTML/DOM sink.",
        remediation="Use textContent/innerText or sanitize HTML with DOMPurify before rendering.",
    ),
    _LineRule(
        rule_id="sast.js.cwe-094.code-injection",
        title="Arbitrary Code Injection via eval/Function (JS/TS)",
        cwe="CWE-94",
        severity=Severity.CRITICAL,
        confidence=0.95,
        pattern=re.compile(
            r"""(?:\beval\s*\(\s*(?!["'][^"'`]*["']\s*\))[^)]+\)|\bnew\s+Function\s*\(\s*(?!["'][^"'`]*["']\s*\))[^)]+\))"""
        ),
        summary="Dynamic input passed to eval() or new Function().",
        remediation="Avoid eval/Function; use JSON.parse() or a safe expression evaluator.",
    ),
    _LineRule(
        rule_id="sast.js.cwe-022.path-traversal",
        title="Path Traversal via unsanitized filesystem path (JS/TS)",
        cwe="CWE-22",
        severity=Severity.HIGH,
        confidence=0.85,
        pattern=re.compile(
            r"""\bfs\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync)\s*\(\s*(?:path\.join\s*\([^)]+\)|`[^`]*\$\{[^}]+\}[^`]*`|[^,)]+\+)"""
        ),
        exclude_file_pattern=re.compile(r"\bpath\.basename\s*\("),
        summary="Dynamic path passed to fs file operation without path.basename/root containment check.",
        remediation="Sanitize user filenames with path.basename() and verify path.resolve() stays inside the base directory.",
    ),
    _LineRule(
        rule_id="sast.js.cwe-295.improper-cert-validation",
        title="TLS certificate validation disabled (JS/TS)",
        cwe="CWE-295",
        severity=Severity.HIGH,
        confidence=0.95,
        pattern=re.compile(
            r"""(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["'])"""
        ),
        summary="TLS certificate verification is explicitly disabled.",
        remediation="Remove rejectUnauthorized: false and NODE_TLS_REJECT_UNAUTHORIZED='0'.",
    ),
    _LineRule(
        rule_id="sast.js.cwe-327.weak-crypto",
        title="Weak cryptographic hash algorithm (JS/TS)",
        cwe="CWE-327",
        severity=Severity.MEDIUM,
        confidence=0.88,
        pattern=re.compile(r"""\bcreateHash\s*\(\s*["'](?:md5|sha1)["']\s*\)""", re.IGNORECASE),
        summary="MD5/SHA-1 is cryptographically broken for security use.",
        remediation="Use sha256/sha512 for integrity, or scrypt/argon2 for passwords.",
    ),
    _LineRule(
        rule_id="sast.js.cwe-918.ssrf",
        title="Potential Server-Side Request Forgery (JS/TS)",
        cwe="CWE-918",
        severity=Severity.HIGH,
        confidence=0.84,
        pattern=re.compile(
            r"""\b(?:fetch|axios\.(?:get|post|put|delete|request))\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|(?!["'`])[a-zA-Z_$][\w$.]*)"""
        ),
        summary="Dynamic URL passed to outbound HTTP request.",
        remediation="Validate URLs against an explicit host/scheme allowlist and block private IP ranges.",
    ),
    _LineRule(
        rule_id="sast.js.cwe-347.jwt-no-verify",
        title="JWT decoded without signature verification or 'none' algorithm (JS/TS)",
        cwe="CWE-347",
        severity=Severity.CRITICAL,
        confidence=0.92,
        pattern=re.compile(
            r"""(?:\bjwt\.decode\s*\(|algorithms\s*:\s*\[\s*["']none["']\s*\])""",
            re.IGNORECASE,
        ),
        exclude_file_pattern=re.compile(r"\bjwt\.verify\s*\("),
        summary="jwt.decode() does not verify signatures; 'none' algorithm permits forged JWTs.",
        remediation="Use jwt.verify() with an explicit strong algorithm allowlist (e.g., ['RS256']).",
    ),
    _LineRule(
        rule_id="sast.js.cwe-1321.prototype-pollution",
        title="Potential Prototype Pollution via __proto__/prototype key access (JS/TS)",
        cwe="CWE-1321",
        severity=Severity.HIGH,
        confidence=0.86,
        pattern=re.compile(r"""(?:\["__proto__"\]|\['__proto__'\]|\.__proto__\s*=|constructor\.prototype\s*\[)"""),
        summary="Direct assignment to __proto__ or constructor.prototype enables prototype pollution.",
        remediation="Reject '__proto__', 'constructor', and 'prototype' keys or use Object.create(null) / Map.",
    ),
)

# ---------------------------------------------------------------------------
# Go Rules
# ---------------------------------------------------------------------------
_GO_RULES: tuple[_LineRule, ...] = (
    _LineRule(
        rule_id="sast.go.cwe-089.sql-injection",
        title="SQL Injection via dynamic query construction (Go)",
        cwe="CWE-89",
        severity=Severity.HIGH,
        confidence=0.91,
        pattern=re.compile(
            r"""\.(?:Query|QueryRow|Exec)(?:Context)?\s*\([^)]*(?:fmt\.Sprintf\s*\(|["`][^"`]*["`]\s*\+)"""
        ),
        require_line_pattern=re.compile(r"(?i)\b(?:select|insert|update|delete|drop|where)\b"),
        summary="String formatting or concatenation passed into database/sql query call.",
        remediation="Use parameterized queries ($1 or ? placeholders) with separate arguments.",
    ),
    _LineRule(
        rule_id="sast.go.cwe-078.command-injection",
        title="OS Command Injection via shell invocation (Go)",
        cwe="CWE-78",
        severity=Severity.CRITICAL,
        confidence=0.92,
        pattern=re.compile(
            r"""\bexec\.Command(?:Context)?\s*\([^)]*["'](?:sh|bash|/bin/sh|/bin/bash)["']\s*,\s*["']-c["']\s*,(?!\s*["`][^"`]*["`]\s*\))"""
        ),
        summary="Dynamic shell command passed to exec.Command('sh', '-c', ...).",
        remediation="Invoke the target binary directly with exec.Command(bin, arg1, arg2) without a shell.",
    ),
    _LineRule(
        rule_id="sast.go.cwe-079.xss",
        title="Cross-Site Scripting via unescaped html/template cast (Go)",
        cwe="CWE-79",
        severity=Severity.HIGH,
        confidence=0.88,
        pattern=re.compile(
            r"""\btemplate\.(?:HTML|JS|URL)\s*\(\s*(?!["`][^"`]*["`]\s*\))[^)]+\)"""
        ),
        summary="Dynamic string cast to template.HTML/JS/URL bypasses Go auto-escaping.",
        remediation="Pass untrusted strings directly to html/template without unsafe type casts.",
    ),
    _LineRule(
        rule_id="sast.go.cwe-022.path-traversal",
        title="Path Traversal via unsanitized file path or http.ServeFile (Go)",
        cwe="CWE-22",
        severity=Severity.HIGH,
        confidence=0.85,
        pattern=re.compile(
            r"""(?:\b(?:os\.ReadFile|os\.Open|ioutil\.ReadFile)\s*\(\s*(?:filepath\.Join\s*\([^)]+\)|["`][^"`]*["`]\s*\+)|\bhttp\.ServeFile\s*\(\s*[^,]+,\s*[^,]+,\s*(?!["`][^"`]*["`]\s*\))[^)]+\))"""
        ),
        exclude_file_pattern=re.compile(r"\bfilepath\.Base\s*\("),
        summary="Dynamic file path passed to file read/open or http.ServeFile without filepath.Base or containment check.",
        remediation="Use filepath.Base() or verify filepath.Clean() stays within the target root directory.",
    ),
    _LineRule(
        rule_id="sast.go.cwe-295.improper-cert-validation",
        title="TLS certificate verification disabled (Go)",
        cwe="CWE-295",
        severity=Severity.HIGH,
        confidence=0.96,
        pattern=re.compile(r"""\bInsecureSkipVerify\s*:\s*true\b"""),
        summary="tls.Config{InsecureSkipVerify: true} disables certificate verification.",
        remediation="Remove InsecureSkipVerify: true and configure trusted RootCAs.",
    ),
    _LineRule(
        rule_id="sast.go.cwe-327.weak-crypto",
        title="Weak cryptographic hash algorithm (Go)",
        cwe="CWE-327",
        severity=Severity.MEDIUM,
        confidence=0.88,
        pattern=re.compile(r"""\b(?:md5|sha1)\.(?:New|Sum)\s*\("""),
        summary="crypto/md5 and crypto/sha1 are cryptographically broken.",
        remediation="Use crypto/sha256 or crypto/sha512 (or golang.org/x/crypto/argon2 for passwords).",
    ),
    _LineRule(
        rule_id="sast.go.cwe-918.ssrf",
        title="Potential Server-Side Request Forgery (Go)",
        cwe="CWE-918",
        severity=Severity.HIGH,
        confidence=0.84,
        pattern=re.compile(
            r"""\bhttp\.(?:Get|Post|Head)\s*\(\s*(?!["`][^"`]*["`]\s*[,)])[a-zA-Z_][\w.]*"""
        ),
        summary="Dynamic URL passed directly to net/http outbound call.",
        remediation="Validate URLs against an allowlist of schemes/hosts and block private/loopback IPs.",
    ),
)

# ---------------------------------------------------------------------------
# Java Rules
# ---------------------------------------------------------------------------
_JAVA_RULES: tuple[_LineRule, ...] = (
    _LineRule(
        rule_id="sast.java.cwe-089.sql-injection",
        title="SQL Injection via string concatenation (Java)",
        cwe="CWE-89",
        severity=Severity.HIGH,
        confidence=0.92,
        pattern=re.compile(
            r"""\.(?:executeQuery|executeUpdate|execute)\s*\(\s*"[^"]*"\s*\+"""
        ),
        require_line_pattern=re.compile(r"(?i)\b(?:select|insert|update|delete|drop|where)\b"),
        summary="Concatenated SQL query string passed to Statement execute method.",
        remediation="Use PreparedStatement with ? placeholders and typed parameter setters.",
    ),
    _LineRule(
        rule_id="sast.java.cwe-078.command-injection",
        title="OS Command Injection via Runtime.exec (Java)",
        cwe="CWE-78",
        severity=Severity.CRITICAL,
        confidence=0.92,
        pattern=re.compile(
            r"""Runtime\.getRuntime\(\)\.exec\s*\(\s*(?!"[^"]*"\s*\))[^)]+\)"""
        ),
        summary="Dynamic command passed to Runtime.getRuntime().exec().",
        remediation="Use ProcessBuilder with a fixed command and explicit argument list.",
    ),
    _LineRule(
        rule_id="sast.java.cwe-502.insecure-deserialization",
        title="Insecure Java Deserialization via ObjectInputStream.readObject",
        cwe="CWE-502",
        severity=Severity.CRITICAL,
        confidence=0.93,
        pattern=re.compile(r"""\.readObject\s*\(\s*\)"""),
        require_line_pattern=re.compile(r"readObject"),
        exclude_file_pattern=re.compile(r"(?:set)?ObjectInputFilter"),
        summary="ObjectInputStream.readObject() without an ObjectInputFilter can lead to RCE.",
        remediation="Use JSON/Protobuf instead of Java serialization, or enforce a strict ObjectInputFilter.",
    ),
    _LineRule(
        rule_id="sast.java.cwe-611.xxe",
        title="XML parser missing XXE protection (Java)",
        cwe="CWE-611",
        severity=Severity.HIGH,
        confidence=0.88,
        pattern=re.compile(
            r"""\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\s*\(\s*\)"""
        ),
        exclude_file_pattern=re.compile(r"disallow-doctype-decl|IS_SUPPORTING_EXTERNAL_ENTITIES"),
        summary="XML parser factory instantiated without disabling DOCTYPE/external entities.",
        remediation="Set feature 'http://apache.org/xml/features/disallow-doctype-decl' to true.",
    ),
    _LineRule(
        rule_id="sast.java.cwe-327.weak-crypto",
        title="Weak cryptographic algorithm (Java)",
        cwe="CWE-327",
        severity=Severity.MEDIUM,
        confidence=0.90,
        pattern=re.compile(
            r"""(?:MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-1|SHA1)"\s*\)|Cipher\.getInstance\s*\(\s*"(?:DES|DESede|RC4|AES/ECB)[^"]*"\s*\))""",
            re.IGNORECASE,
        ),
        summary="Deprecated/weak digest or cipher mode detected.",
        remediation="Use SHA-256/SHA-3 for digests and AES/GCM/NoPadding for symmetric encryption.",
    ),
    _LineRule(
        rule_id="sast.java.cwe-022.path-traversal",
        title="Path Traversal via unsanitized file path (Java)",
        cwe="CWE-22",
        severity=Severity.HIGH,
        confidence=0.86,
        pattern=re.compile(
            r"""(?:\bnew\s+(?:FileInputStream|FileOutputStream|FileReader|FileWriter|File)\s*\(\s*(?!"[^"]*"\s*\))[^)]+\)|\bFiles\.(?:readAllBytes|readString|newInputStream|write)\s*\(\s*Paths\.get\s*\(\s*(?!"[^"]*"\s*\))[^)]+\))"""
        ),
        exclude_file_pattern=re.compile(r"\bgetCanonicalPath\s*\(|\.normalize\s*\(\s*\)\s*\.startsWith\s*\("),
        summary="Dynamic file path passed to Java file I/O API without canonical path containment verification.",
        remediation="Resolve with Path.normalize() or File.getCanonicalPath() and verify the path starts with the allowed base directory.",
    ),
    _LineRule(
        rule_id="sast.java.cwe-330.weak-randomness",
        title="Predictable java.util.Random used in security context (Java)",
        cwe="CWE-330",
        severity=Severity.MEDIUM,
        confidence=0.86,
        pattern=re.compile(r"""\bnew\s+(?:java\.util\.)?Random\s*\("""),
        require_line_pattern=re.compile(r"(?i)(?:token|secret|password|key|nonce|otp|session|csrf|auth)"),
        summary="java.util.Random is predictable and unsafe for security tokens or keys.",
        remediation="Use java.security.SecureRandom instead.",
    ),
)

# ---------------------------------------------------------------------------
# C / C++ Rules
# ---------------------------------------------------------------------------
_C_CPP_RULES: tuple[_LineRule, ...] = (
    _LineRule(
        rule_id="sast.c.cwe-120.buffer-overflow",
        title="Unbounded buffer copy/read function (C/C++)",
        cwe="CWE-120",
        severity=Severity.CRITICAL,
        confidence=0.93,
        pattern=re.compile(r"""\b(?:strcpy|strcat|gets|sprintf)\s*\("""),
        summary="Unbounded C library call can overflow destination buffers.",
        remediation="Use bounded equivalents (snprintf, strlcpy/strncpy with null termination, fgets).",
    ),
    _LineRule(
        rule_id="sast.c.cwe-134.format-string",
        title="Uncontrolled Format String vulnerability (C/C++)",
        cwe="CWE-134",
        severity=Severity.HIGH,
        confidence=0.90,
        pattern=re.compile(
            r"""\b(?:printf\s*\(\s*(?!")[a-zA-Z_][\w.->]*\s*\)|fprintf\s*\(\s*[^,]+,\s*(?!")[a-zA-Z_][\w.->]*\s*\)|syslog\s*\(\s*[^,]+,\s*(?!")[a-zA-Z_][\w.->]*\s*\))"""
        ),
        summary="Non-literal format string passed directly to printf/fprintf/syslog.",
        remediation='Always pass a constant format literal (e.g., printf("%s", user_input)).',
    ),
    _LineRule(
        rule_id="sast.c.cwe-078.command-injection",
        title="OS Command Injection via system/popen (C/C++)",
        cwe="CWE-78",
        severity=Severity.CRITICAL,
        confidence=0.92,
        pattern=re.compile(
            r"""\b(?:system|popen)\s*\(\s*(?!")[a-zA-Z_][\w.->]*"""
        ),
        summary="Dynamic command buffer passed to shell-invoking system()/popen().",
        remediation="Use execve()/posix_spawn() with explicit argument arrays instead of a shell.",
    ),
    _LineRule(
        rule_id="sast.c.cwe-330.weak-randomness",
        title="Predictable rand() used for security-sensitive value (C/C++)",
        cwe="CWE-330",
        severity=Severity.MEDIUM,
        confidence=0.86,
        pattern=re.compile(r"""\brand\s*\(\s*\)"""),
        require_line_pattern=re.compile(r"(?i)(?:token|secret|password|key|nonce|otp|session|csrf|auth)"),
        summary="C stdlib rand() is predictable and unsuitable for cryptographic/security values.",
        remediation="Use OS CSPRNG APIs (getrandom, arc4random_buf, or OpenSSL RAND_bytes).",
    ),
)


def scan_multilang_file(file_path: Path, rel_path: str) -> tuple[list[Finding], str | None]:
    """Dispatch a non-Python source file to its language-specific SAST rules."""
    suffix = file_path.suffix.lower()
    if suffix in JS_TS_EXTENSIONS:
        rules = _JS_TS_RULES
    elif suffix in GO_EXTENSIONS:
        rules = _GO_RULES
    elif suffix in JAVA_EXTENSIONS:
        rules = _JAVA_RULES
    elif suffix in C_CPP_EXTENSIONS:
        rules = _C_CPP_RULES
    else:
        return [], None

    try:
        source = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        return [], f"IO error reading {rel_path}: {exc}"

    return _run_line_rules(rel_path=rel_path, source=source, rules=rules), None
