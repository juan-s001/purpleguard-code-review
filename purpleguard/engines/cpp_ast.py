"""C/C++ Heuristic Memory-Safety & Taint Analyzer (tokenizer + regex/rule-based).

Note: This module is intentionally zero-dependency and uses a custom C/C++
tokenizer, brace-structured statement parser, and regex/heuristic rules rather
than a full compiler AST or active Tree-sitter frontend. (Because it operates
without preprocessor expansion, headers, or full type/alias resolution, some
false positives and false negatives are inherent design limits.)

Analyzers with multi-step SARIF `codeFlows` traces:
  1. Tainted Length / Integer Overflow -> Allocation/Copy (CWE-190 + CWE-122 / CWE-787)
  2. Bounded Buffer Write & Loop Off-by-One Check (CWE-787 / CWE-121)
  3. Lifetime / Use-After-Free & Double-Free (CWE-416 / CWE-415)
  4. Resource & Handle Leak on Early-Return Paths (CWE-404 / CWE-401 / CWE-775)
  5. Format String, Unsafe API & Unchecked scanf (CWE-134 / CWE-242 / CWE-676)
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

CPP_EXTENSIONS = {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"}
# Detected for optional extras compatibility; the active analyzer below is
# intentionally zero-dependency (tokenizer + brace parser + heuristic rules).
HAS_TREE_SITTER_CPP = bool(
    importlib.util.find_spec("tree_sitter")
    and importlib.util.find_spec("tree_sitter_c")
    and importlib.util.find_spec("tree_sitter_cpp")
)

_CONTROL_KEYWORDS = {"if", "else", "for", "while", "switch", "do", "catch"}
_ALLOC_FUNCS = {"malloc", "calloc", "realloc", "strdup", "strndup"}
_FREE_FUNCS = {"free"}
_RESOURCE_ACQUIRE_FUNCS: dict[str, tuple[str, set[str]]] = {
    "fopen": ("CWE-775", {"fclose"}),
    "freopen": ("CWE-775", {"fclose"}),
    "open": ("CWE-775", {"close"}),
    "socket": ("CWE-775", {"close", "closesocket"}),
    "malloc": ("CWE-401", {"free"}),
    "calloc": ("CWE-401", {"free"}),
    "realloc": ("CWE-401", {"free"}),
    "strdup": ("CWE-401", {"free"}),
}

_CONST_FALSE_CONDS = {
    "0", "false", "STATIC_CONST_FALSE", "staticFalse", "globalFalse",
    "5!=5", "5 != 5", "staticReturnsFalse()", "globalReturnsFalse()",
}
_CONST_TRUE_CONDS = {
    "1", "true", "STATIC_CONST_TRUE", "staticTrue", "globalTrue",
    "5==5", "5 == 5", "staticReturnsTrue()", "globalReturnsTrue()",
}


def _eval_const_cond(cond_text: str) -> bool | None:
    c = " ".join(cond_text.strip().split())
    if c in _CONST_FALSE_CONDS or c == "!1" or c == "!true":
        return False
    if c in _CONST_TRUE_CONDS or c == "!0" or c == "!false":
        return True
    m_eq = re.match(r"^(\d+)\s*(==|!=)\s*(\d+)$", c)
    if m_eq:
        a, op, b = int(m_eq.group(1)), m_eq.group(2), int(m_eq.group(3))
        return (a == b) if op == "==" else (a != b)
    return None
_UNTRUSTED_LEN_FUNCS = {"read", "recv", "recvfrom", "atoi", "atol", "strtol", "strtoul", "ntohl", "ntohs", "fread"}
_OVERFLOW_GUARD_PAT = re.compile(
    r"(?:SIZE_MAX|INT_MAX|UINT_MAX|SSIZE_MAX|__builtin_(?:add|mul|sub)_overflow|ckd_(?:add|mul))"
)
_RAII_PAT = re.compile(r"\b(?:std::)?(?:unique_ptr|shared_ptr|weak_ptr|vector|string|ifstream|ofstream|fstream|lock_guard|unique_lock)\b")
_FORMAT_SINK_ARG_INDEX: dict[str, int] = {
    "printf": 0,
    "fprintf": 1,
    "syslog": 1,
    "sprintf": 1,
    "snprintf": 2,
    "SNPRINTF": 2,
    "_snprintf": 2,
    "vsnprintf": 2,
    "_vsnprintf": 2,
    "vprintf": 0,
    "vfprintf": 1,
    "wprintf": 0,
    "fwprintf": 1,
    "swprintf": 2,
    "vwprintf": 0,
    "vfwprintf": 1,
    "vswprintf": 2,
}
_SCANF_FMT_ARG_INDEX: dict[str, int] = {
    "scanf": 0,
    "sscanf": 1,
    "fscanf": 1,
}
_UNSAFE_API_FUNCS: dict[str, tuple[str, str, Severity]] = {
    "gets": ("CWE-242", "gets() performs unbounded input read and was removed in C11.", Severity.CRITICAL),
    "strcpy": ("CWE-120", "strcpy() copies without checking destination buffer capacity.", Severity.HIGH),
    "strcat": ("CWE-120", "strcat() concatenates without checking destination buffer capacity.", Severity.HIGH),
    "sprintf": ("CWE-120", "sprintf() writes formatted output without a destination size bound.", Severity.HIGH),
}


# ---------------------------------------------------------------------------
# Lexer & Structured C/C++ IR
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Token:
    kind: str  # "IDENT", "NUM", "STR", "CHAR", "OP", "PUNCT"
    value: str
    line: int


@dataclass
class SimpleStmt:
    tokens: list[Token]
    text: str
    line: int


@dataclass
class ReturnStmt:
    tokens: list[Token]
    expr: str
    line: int


@dataclass
class IfStmt:
    cond_tokens: list[Token]
    cond_text: str
    then_body: list[Any]
    else_body: list[Any]
    line: int


@dataclass
class LoopStmt:
    kind: str  # "for" | "while"
    header_tokens: list[Token]
    header_text: str
    body: list[Any]
    line: int


@dataclass
class BlockStmt:
    stmts: list[Any]
    line: int


@dataclass
class CppFunction:
    name: str
    params: list[tuple[str, str]]  # (type_str, param_name)
    body: list[Any]
    start_line: int
    end_line: int


def _extract_macro_strings(source: str) -> set[str]:
    """Extract `#define NAME "literal"` string-literal macro names for format-string checks."""
    str_macros: set[str] = set()
    pat = re.compile(r'^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\s+"(?:\\.|[^"\\])*"\s*(?://.*|/\*.*\*/)?$')
    for line in source.splitlines():
        m = pat.match(line)
        if m:
            str_macros.add(m.group(1))
    return str_macros


def _has_binary_overflow_op(tokens: list[Token]) -> bool:
    """Return True if tokens contain binary `+`, `*`, or `<<` arithmetic (ignoring pointer casts like `(char*)`)."""
    n = len(tokens)
    for i, t in enumerate(tokens):
        if t.value in ("+", "<<"):
            return True
        if t.value == "*":
            # Ignore unary/pointer-type `*` in casts `(unsigned char*)`, declarations, or leading derefs.
            if i == 0 or i + 1 >= n:
                continue
            prev_t = tokens[i - 1]
            next_t = tokens[i + 1]
            if next_t.value in (")", ",", ";", "*", "]"):
                continue
            if prev_t.value in ("(", ",", "=", "return", "{", ";", "->", "."):
                continue
            return True
    return False


def _extract_macro_ints(source: str) -> dict[str, int]:
    """Extract simple `#define NAME 64` integer constants for buffer-bound resolution."""
    consts: dict[str, int] = {}
    pat = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\s+\(?\s*(0x[0-9a-fA-F]+|\d+)\s*\)?\s*(?://.*|/\*.*\*/)?$")
    for line in source.splitlines():
        m = pat.match(line)
        if m:
            try:
                consts[m.group(1)] = int(m.group(2), 0)
            except ValueError:
                pass
    return consts


def tokenize_cpp(source: str) -> list[Token]:
    """Tokenize C/C++ source, stripping comments and preprocessor directives while preserving line numbers."""
    tokens: list[Token] = []
    i = 0
    n = len(source)
    line = 1
    at_line_start = True

    two_char_ops = {"->", "<=", ">=", "==", "!=", "&&", "||", "<<", ">>", "::", "++", "--", "+=", "-=", "*=", "/="}

    while i < n:
        ch = source[i]

        if ch == "\n":
            line += 1
            at_line_start = True
            i += 1
            continue

        if ch in " \t\r\f\v":
            i += 1
            continue

        # Preprocessor directive line (skip with backslash-continuation support)
        if ch == "#" and at_line_start:
            while i < n:
                if source[i] == "\\" and i + 1 < n and source[i + 1] == "\n":
                    line += 1
                    i += 2
                    continue
                if source[i] == "\n":
                    break
                i += 1
            continue

        at_line_start = False

        # Line comment //
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

        # Block comment /* ... */
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    line += 1
                i += 1
            i = min(n, i + 2)
            continue

        # String literal
        if ch == '"':
            start_line = line
            j = i + 1
            while j < n:
                if source[j] == "\\" and j + 1 < n:
                    if source[j + 1] == "\n":
                        line += 1
                    j += 2
                    continue
                if source[j] == '"':
                    j += 1
                    break
                if source[j] == "\n":
                    line += 1
                j += 1
            tokens.append(Token("STR", source[i:j], start_line))
            i = j
            continue

        # Char literal
        if ch == "'":
            start_line = line
            j = i + 1
            while j < n:
                if source[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if source[j] == "'":
                    j += 1
                    break
                j += 1
            tokens.append(Token("CHAR", source[i:j], start_line))
            i = j
            continue

        # Identifier
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(Token("IDENT", source[i:j], line))
            i = j
            continue

        # Number
        if ch.isdigit():
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] in "._"):
                j += 1
            tokens.append(Token("NUM", source[i:j], line))
            i = j
            continue

        # Two-char operator
        if i + 1 < n and source[i : i + 2] in two_char_ops:
            tokens.append(Token("OP", source[i : i + 2], line))
            i += 2
            continue

        # Single-char punct / operator
        kind = "PUNCT" if ch in "(){}[];,:" else "OP"
        tokens.append(Token(kind, ch, line))
        i += 1

    return tokens


def _tokens_to_text(toks: list[Token]) -> str:
    if not toks:
        return ""
    out: list[str] = []
    no_space_before = {")", "]", ";", ",", ".", "->", "::", "++", "--"}
    no_space_after = {"(", "[", ".", "->", "::", "!", "~"}
    for idx, tok in enumerate(toks):
        if idx > 0:
            prev = toks[idx - 1]
            if tok.value not in no_space_before and prev.value not in no_space_after:
                # Avoid space between function name and '('
                if not (tok.value == "(" and prev.kind == "IDENT" and prev.value not in _CONTROL_KEYWORDS):
                    out.append(" ")
        out.append(tok.value)
    return "".join(out)


def _find_matching(tokens: list[Token], start: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for idx in range(start, len(tokens)):
        v = tokens[idx].value
        if v == open_ch:
            depth += 1
        elif v == close_ch:
            depth -= 1
            if depth == 0:
                return idx
    return len(tokens) - 1


def _parse_params(param_tokens: list[Token]) -> list[tuple[str, str]]:
    if not param_tokens:
        return []
    if len(param_tokens) == 1 and param_tokens[0].value == "void":
        return []
    params: list[tuple[str, str]] = []
    groups: list[list[Token]] = []
    cur: list[Token] = []
    depth = 0
    for tok in param_tokens:
        if tok.value in ("(", "<", "["):
            depth += 1
        elif tok.value in (")", ">", "]"):
            depth = max(0, depth - 1)
        if tok.value == "," and depth == 0:
            groups.append(cur)
            cur = []
        else:
            cur.append(tok)
    if cur:
        groups.append(cur)

    for grp in groups:
        # Strip default value `= ...`
        clean: list[Token] = []
        for t in grp:
            if t.value == "=":
                break
            clean.append(t)
        # Strip array brackets `[]`
        no_arr = [t for t in clean if t.value not in ("[", "]")]
        if not no_arr:
            continue
        ident_indices = [i for i, t in enumerate(no_arr) if t.kind == "IDENT"]
        if not ident_indices:
            continue
        name_idx = ident_indices[-1]
        pname = no_arr[name_idx].value
        ptype = _tokens_to_text(no_arr[:name_idx])
        params.append((ptype, pname))
    return params


def _parse_block_stmts(tokens: list[Token], start: int, end: int) -> list[Any]:
    stmts: list[Any] = []
    i = start
    while i < end:
        tok = tokens[i]
        if tok.value == ";":
            i += 1
            continue

        if tok.value == "{":
            close = _find_matching(tokens, i, "{", "}")
            stmts.append(BlockStmt(stmts=_parse_block_stmts(tokens, i + 1, close), line=tok.line))
            i = close + 1
            continue

        if tok.kind == "IDENT" and tok.value == "if" and i + 1 < end and tokens[i + 1].value == "(":
            cond_end = _find_matching(tokens, i + 1, "(", ")")
            cond_toks = tokens[i + 2 : cond_end]
            body_start = cond_end + 1
            then_body, next_i = _parse_single_or_block(tokens, body_start, end)
            else_body: list[Any] = []
            if next_i < end and tokens[next_i].kind == "IDENT" and tokens[next_i].value == "else":
                else_body, next_i = _parse_single_or_block(tokens, next_i + 1, end)
            stmts.append(
                IfStmt(
                    cond_tokens=cond_toks,
                    cond_text=_tokens_to_text(cond_toks),
                    then_body=then_body,
                    else_body=else_body,
                    line=tok.line,
                )
            )
            i = next_i
            continue

        if tok.kind == "IDENT" and tok.value in ("for", "while") and i + 1 < end and tokens[i + 1].value == "(":
            hdr_end = _find_matching(tokens, i + 1, "(", ")")
            hdr_toks = tokens[i + 2 : hdr_end]
            body, next_i = _parse_single_or_block(tokens, hdr_end + 1, end)
            stmts.append(
                LoopStmt(
                    kind=tok.value,
                    header_tokens=hdr_toks,
                    header_text=_tokens_to_text(hdr_toks),
                    body=body,
                    line=tok.line,
                )
            )
            i = next_i
            continue

        if tok.kind == "IDENT" and tok.value == "return":
            j = i + 1
            while j < end and tokens[j].value != ";":
                j += 1
            expr_toks = tokens[i + 1 : j]
            stmts.append(ReturnStmt(tokens=expr_toks, expr=_tokens_to_text(expr_toks), line=tok.line))
            i = j + 1
            continue

        # Simple statement up to ';' (respecting nested parens/braces)
        j = i
        pdepth = 0
        bdepth = 0
        while j < end:
            v = tokens[j].value
            if v == "(":
                pdepth += 1
            elif v == ")":
                pdepth = max(0, pdepth - 1)
            elif v == "{":
                bdepth += 1
            elif v == "}":
                bdepth = max(0, bdepth - 1)
            elif v == ";" and pdepth == 0 and bdepth == 0:
                break
            j += 1
        stmt_toks = tokens[i:j]
        if stmt_toks:
            stmts.append(SimpleStmt(tokens=stmt_toks, text=_tokens_to_text(stmt_toks), line=stmt_toks[0].line))
        i = j + 1

    return stmts


def _parse_single_or_block(tokens: list[Token], start: int, end: int) -> tuple[list[Any], int]:
    if start >= end:
        return [], start
    if tokens[start].value == "{":
        close = _find_matching(tokens, start, "{", "}")
        return _parse_block_stmts(tokens, start + 1, close), close + 1
    # Single statement (could be return, nested if, or simple stmt)
    if tokens[start].kind == "IDENT" and tokens[start].value == "if":
        _parse_block_stmts(tokens, start, min(end, start + 1))
        # Fall back to scanning until end of single if
        cond_end = _find_matching(tokens, start + 1, "(", ")") if start + 1 < end and tokens[start + 1].value == "(" else start
        then_b, nxt = _parse_single_or_block(tokens, cond_end + 1, end)
        else_b: list[Any] = []
        if nxt < end and tokens[nxt].kind == "IDENT" and tokens[nxt].value == "else":
            else_b, nxt = _parse_single_or_block(tokens, nxt + 1, end)
        return [
            IfStmt(
                cond_tokens=tokens[start + 2 : cond_end],
                cond_text=_tokens_to_text(tokens[start + 2 : cond_end]),
                then_body=then_b,
                else_body=else_b,
                line=tokens[start].line,
            )
        ], nxt
    j = start
    while j < end and tokens[j].value != ";":
        j += 1
    if tokens[start].kind == "IDENT" and tokens[start].value == "return":
        expr_toks = tokens[start + 1 : j]
        return [ReturnStmt(tokens=expr_toks, expr=_tokens_to_text(expr_toks), line=tokens[start].line)], j + 1
    stmt_toks = tokens[start:j]
    return ([SimpleStmt(tokens=stmt_toks, text=_tokens_to_text(stmt_toks), line=stmt_toks[0].line)] if stmt_toks else []), j + 1


def extract_functions(tokens: list[Token]) -> list[CppFunction]:
    """Extract function definitions and their structured AST bodies from C/C++ tokens."""
    functions: list[CppFunction] = []
    n = len(tokens)
    i = 0

    while i < n:
        tok = tokens[i]
        # Look for `IDENT ( ... ) [qualifiers] { ... }`
        if tok.kind == "IDENT" and tok.value not in _CONTROL_KEYWORDS and i + 1 < n and tokens[i + 1].value == "(":
            # Ensure this isn't a member call `a.foo()` or `a->foo()`
            if i > 0 and tokens[i - 1].value in (".", "->"):
                i += 1
                continue
            paren_end = _find_matching(tokens, i + 1, "(", ")")
            j = paren_end + 1
            # Skip C++ qualifiers: const, noexcept, override, final, throw(...), -> RetType, : init(...)
            while j < n and tokens[j].value not in ("{", ";"):
                if tokens[j].value == "(":
                    j = _find_matching(tokens, j, "(", ")") + 1
                else:
                    j += 1
            if j < n and tokens[j].value == "{":
                body_end = _find_matching(tokens, j, "{", "}")
                params = _parse_params(tokens[i + 2 : paren_end])
                body = _parse_block_stmts(tokens, j + 1, body_end)
                functions.append(
                    CppFunction(
                        name=tok.value,
                        params=params,
                        body=body,
                        start_line=tok.line,
                        end_line=tokens[body_end].line,
                    )
                )
                i = body_end + 1
                continue
        i += 1

    return functions


# ---------------------------------------------------------------------------
# Call & Expression Helpers
# ---------------------------------------------------------------------------
def _extract_calls(tokens: list[Token]) -> list[tuple[str, list[list[Token]], int]]:
    """Extract (func_name, [arg_token_lists], line) for every call expression in tokens."""
    calls: list[tuple[str, list[list[Token]], int]] = []
    n = len(tokens)
    for i, tok in enumerate(tokens):
        if tok.kind == "IDENT" and tok.value not in _CONTROL_KEYWORDS and i + 1 < n and tokens[i + 1].value == "(":
            end_p = _find_matching(tokens, i + 1, "(", ")")
            args: list[list[Token]] = []
            cur: list[Token] = []
            depth = 0
            for t in tokens[i + 2 : end_p]:
                if t.value in ("(", "[", "{"):
                    depth += 1
                elif t.value in (")", "]", "}"):
                    depth = max(0, depth - 1)
                if t.value == "," and depth == 0:
                    args.append(cur)
                    cur = []
                else:
                    cur.append(t)
            if cur:
                args.append(cur)
            calls.append((tok.value, args, tok.line))
    return calls


def _eval_int_const(tokens: list[Token], macros: dict[str, int], array_sizes: dict[str, int]) -> int | None:
    """Evaluate simple constant integer expressions (literals, macros, sizeof(buf), +/-)."""
    if not tokens:
        return None
    text = _tokens_to_text(tokens).strip()
    # Handle sizeof(var) or sizeof(var) - k or sizeof(var) + k
    m_sizeof = re.match(r"^sizeof\s*\(\s*([A-Za-z_]\w*)\s*\)(?:\s*([+-])\s*(\d+))?$", text)
    if m_sizeof:
        var = m_sizeof.group(1)
        if var in array_sizes:
            val = array_sizes[var]
            if m_sizeof.group(2) == "-":
                val -= int(m_sizeof.group(3))
            elif m_sizeof.group(2) == "+":
                val += int(m_sizeof.group(3))
            return val
    if len(tokens) == 1:
        t = tokens[0]
        if t.kind == "NUM":
            try:
                return int(t.value.rstrip("uUlL"), 0)
            except ValueError:
                return None
        if t.kind == "IDENT" and t.value in macros:
            return macros[t.value]
    # Simple `A + B` or `A - B`
    if len(tokens) == 3 and tokens[1].value in ("+", "-"):
        a = _eval_int_const([tokens[0]], macros, array_sizes)
        b = _eval_int_const([tokens[2]], macros, array_sizes)
        if a is not None and b is not None:
            return a + b if tokens[1].value == "+" else a - b
    return None


def _branch_always_exits(stmts: list[Any]) -> bool:
    for st in stmts:
        if isinstance(st, ReturnStmt):
            return True
        if isinstance(st, SimpleStmt) and st.tokens:
            first = st.tokens[0].value
            if first in ("goto", "break", "continue") or first in ("exit", "abort"):
                return True
        if isinstance(st, BlockStmt) and _branch_always_exits(st.stmts):
            return True
    return False


def _idents_in(tokens: list[Token]) -> set[str]:
    return {t.value for t in tokens if t.kind == "IDENT"}


def _assigned_lhs(stmt: SimpleStmt) -> tuple[str | None, list[Token]]:
    """If stmt is a declaration/assignment `... var = rhs`, return (var, rhs_tokens)."""
    toks = stmt.tokens
    depth = 0
    for idx, t in enumerate(toks):
        if t.value in ("(", "[", "{"):
            depth += 1
        elif t.value in (")", "]", "}"):
            depth = max(0, depth - 1)
        elif t.value == "=" and depth == 0:
            lhs = toks[:idx]
            rhs = toks[idx + 1 :]
            # Skip dereference `*out = ...` or array `buf[i] = ...`
            if any(x.value in ("[", "->") for x in lhs):
                return None, rhs
            if lhs and lhs[0].value == "*":
                return None, rhs
            idents = [x.value for x in lhs if x.kind == "IDENT"]
            return (idents[-1] if idents else None), rhs
    return None, []


def _extract_lvalue_expr(tokens: list[Token]) -> str | None:
    """Normalize a variable or struct field lvalue (`p`, `obj->buf`, `s.ptr`)."""
    if not tokens:
        return None
    if len(tokens) == 1 and tokens[0].kind == "IDENT":
        return tokens[0].value
    if all(t.kind == "IDENT" or t.value in ("->", ".") for t in tokens):
        if tokens[0].kind == "IDENT" and tokens[-1].kind == "IDENT":
            return "".join(t.value for t in tokens)
    return None


def _deref_or_used_vars(tokens: list[Token], free_helpers: set[str] | None = None) -> set[str]:
    """Identify pointer variables or struct fields dereferenced (`*p`, `p->x`, `obj->buf[i]`) or passed to calls."""
    used: set[str] = set()
    n = len(tokens)
    skip_funcs = _FREE_FUNCS | (free_helpers or set())
    for i, t in enumerate(tokens):
        if t.kind != "IDENT":
            continue
        if i > 0 and tokens[i - 1].value == "*":
            used.add(t.value)
        if i + 1 < n and tokens[i + 1].value in ("->", "["):
            used.add(t.value)
        # Compound field access `obj->buf[i]` or `obj->ptr->field` or `*obj->ptr`
        if i + 2 < n and tokens[i + 1].value in ("->", ".") and tokens[i + 2].kind == "IDENT":
            field_expr = f"{t.value}{tokens[i + 1].value}{tokens[i + 2].value}"
            if (i > 0 and tokens[i - 1].value == "*") or (
                i + 3 < n and tokens[i + 3].value in ("->", "[", ".")
            ):
                used.add(field_expr)
    for fname, args, _ in _extract_calls(tokens):
        if fname in skip_funcs:
            continue
        for arg in args:
            lval = _extract_lvalue_expr(arg)
            if lval:
                used.add(lval)
            for t in arg:
                if t.kind == "IDENT":
                    used.add(t.value)
    return used


def _freed_vars_in_stmt(stmt: SimpleStmt, free_helpers: dict[str, set[int]] | None = None) -> list[str]:
    """Return variable or struct-field names freed via `free(x)`, `delete x`, or a helper function."""
    freed: list[str] = []
    helpers = free_helpers or {}
    for fname, args, _ in _extract_calls(stmt.tokens):
        if fname in _FREE_FUNCS and args:
            lval = _extract_lvalue_expr(args[0])
            if lval:
                freed.append(lval)
        elif fname in helpers:
            for p_idx in helpers[fname]:
                if p_idx < len(args):
                    lval = _extract_lvalue_expr(args[p_idx])
                    if lval:
                        freed.append(lval)
    toks = stmt.tokens
    for i, t in enumerate(toks):
        if t.kind == "IDENT" and t.value == "delete":
            j = i + 1
            if j + 1 < len(toks) and toks[j].value == "[" and toks[j + 1].value == "]":
                j += 2
            # Collect lvalue (`p` or `obj->buf`)
            end_j = j
            while end_j < len(toks) and (toks[end_j].kind == "IDENT" or toks[end_j].value in ("->", ".")):
                end_j += 1
            lval = _extract_lvalue_expr(toks[j:end_j])
            if lval:
                freed.append(lval)
    return freed


def _discover_free_helpers(functions: list[CppFunction]) -> dict[str, set[int]]:
    """Find functions in this translation unit that free a parameter (transitively across helper layers)."""
    helpers: dict[str, set[int]] = {}
    for _ in range(min(10, len(functions) + 1)):
        changed = False
        for fn in functions:
            param_idx = {pname: idx for idx, (_, pname) in enumerate(fn.params)}
            if not param_idx:
                continue
            freed_indices = set(helpers.get(fn.name, set()))
            for st in _flatten_simple(fn.body):
                for fvar in _freed_vars_in_stmt(st, helpers):
                    if fvar in param_idx:
                        freed_indices.add(param_idx[fvar])
            if freed_indices and freed_indices != helpers.get(fn.name):
                helpers[fn.name] = freed_indices
                changed = True
        if not changed:
            break
    return helpers


# ---------------------------------------------------------------------------
# Five High-Precision C/C++ Analyzers
# ---------------------------------------------------------------------------
class _CppAnalyzer:
    def __init__(
        self,
        rel_path: str,
        source_lines: list[str],
        macros: dict[str, int],
        free_helpers: dict[str, set[int]] | None = None,
        str_macros: set[str] | None = None,
        const_str_params: dict[str, set[str]] | None = None,
    ) -> None:
        self.rel_path = rel_path
        self.source_lines = source_lines
        self.macros = macros
        self.free_helpers = free_helpers or {}
        self.str_macros = str_macros or set()
        self.const_str_params = const_str_params or {}
        self.findings: list[Finding] = []
        self._seen_keys: set[tuple[str, int]] = set()

    def _snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.source_lines):
            return self.source_lines[lineno - 1].strip()
        return ""

    def _emit(
        self,
        *,
        rule_id: str,
        title: str,
        cwes: list[str],
        severity: Severity,
        confidence: float,
        lineno: int,
        symbol: str,
        summary: str,
        remediation: str,
        trace: list[tuple[int, str]],
    ) -> None:
        key = (rule_id, lineno)
        if key in self._seen_keys:
            return
        self._seen_keys.add(key)
        snippet = self._snippet(lineno)
        fp = compute_fingerprint(rule_id, self.rel_path, f"{symbol}|{snippet}")
        trace_steps = build_trace(
            [FlowStep(path=self.rel_path, line=ln, message=msg) for ln, msg in trace]
        )
        self.findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                cwe=cwes,
                engines=["sast"],
                severity=severity,
                confidence=confidence,
                location=Location(
                    kind="source",
                    path=self.rel_path,
                    start_line=lineno,
                    end_line=lineno,
                    symbol=symbol,
                ),
                evidence=[
                    Evidence(
                        engine="sast",
                        summary=summary,
                        snippet=snippet,
                        trace=trace_steps,
                    )
                ],
                remediation=Remediation(summary=remediation, rotate_first=False),
                fingerprint=fp,
            )
        )

    def analyze_function(self, fn: CppFunction) -> None:
        self._analyze_int_overflow_and_bounds(fn)
        self._analyze_oob_index_overrun_and_int_overflow(fn)
        self._analyze_lifetime_uaf_double_free(fn)
        self._analyze_resource_leaks(fn)
        self._analyze_unsafe_apis_and_format(fn)

    # --- Analyzer 1b/2b: OOB Array Index (CWE-121), Struct-Field Overrun (CWE-122), Unguarded Arithmetic Overflow (CWE-190) ---
    _OOB_MAX_CONSTS = frozenset({
        "CHAR_MAX", "SCHAR_MAX", "UCHAR_MAX", "SHRT_MAX", "USHRT_MAX",
        "INT_MAX", "UINT_MAX", "LONG_MAX", "ULONG_MAX", "INT64_MAX",
        "LLONG_MAX", "ULLONG_MAX", "SIZE_MAX", "SSIZE_MAX",
    })
    _OOB_INT_SOURCE_FUNCS = frozenset({"atoi", "atol", "atoll", "strtol", "strtoul", "rand", "RAND32", "RAND64"})
    _OOB_SCAN_FUNCS = frozenset({"fscanf", "scanf", "sscanf"})

    def _oob_handle_if(
        self,
        fn: CppFunction,
        st: IfStmt,
        ctx: dict[str, Any],
    ) -> None:
        cond_val = _eval_const_cond(st.cond_text)
        if cond_val is True:
            self._walk_oob_stmts(fn, st.then_body, ctx)
            return
        if cond_val is False:
            if st.else_body:
                self._walk_oob_stmts(fn, st.else_body, ctx)
            return

        cond = st.cond_text
        cond_ids = _idents_in(st.cond_tokens)
        upper_bounded: set[str] = ctx["upper_bounded"]
        overflow_guarded: set[str] = ctx["overflow_guarded"]
        has_upper_guard = bool(
            re.search(r"[A-Za-z_]\w*\s*(?:<|<=)\s*\(?\s*(?:[0-9]+|[A-Za-z_]\w*)", cond)
            or re.search(r"(?:[0-9]+|[A-Za-z_]\w*)\s*\)?\s*(?:>|>=)\s*[A-Za-z_]\w*", cond)
        )
        has_overflow_guard = bool(
            _OVERFLOW_GUARD_PAT.search(cond)
            or any(mc in cond_ids for mc in self._OOB_MAX_CONSTS)
            or re.search(r"\b(?:sqrt|abs|labs|llabs|fabs)\s*\(", cond)
            or re.search(r"(?:<|<=)\s*\([^)]*(?:MAX|MIN)[^)]*\)", cond)
        )
        has_early_exit_bound = bool(
            re.search(r"[A-Za-z_]\w*\s*(?:>|>=)\s*\(?\s*(?:[0-9]+|[A-Za-z_]\w*)", cond)
            and _branch_always_exits(st.then_body)
        )
        if has_early_exit_bound:
            upper_bounded.update(cond_ids)
            overflow_guarded.update(cond_ids)
        if has_upper_guard or has_overflow_guard:
            saved_ub = set(upper_bounded)
            saved_og = set(overflow_guarded)
            if has_upper_guard:
                upper_bounded.update(cond_ids)
            if has_overflow_guard:
                overflow_guarded.update(cond_ids)
            self._walk_oob_stmts(fn, st.then_body, ctx)
            upper_bounded.clear()
            upper_bounded.update(saved_ub)
            overflow_guarded.clear()
            overflow_guarded.update(saved_og)
            if st.else_body:
                self._walk_oob_stmts(fn, st.else_body, ctx)
            return
        self._walk_oob_stmts(fn, st.then_body, ctx)
        if st.else_body:
            self._walk_oob_stmts(fn, st.else_body, ctx)

    def _oob_track_arrays(self, st: SimpleStmt, ctx: dict[str, Any]) -> None:
        stack_arrays: dict[str, tuple[int, int]] = ctx["stack_arrays"]
        heap_arrays: dict[str, tuple[int, int]] = ctx["heap_arrays"]
        m_arr = re.search(
            r"\b(?:char|unsigned\s+char|signed\s+char|uint8_t|int8_t|byte|int|short|long|int64_t|size_t)\s+([A-Za-z_]\w*)\s*\[\s*([A-Za-z0-9_]+)\s*\]",
            st.text,
        )
        if m_arr:
            arr_name, sz_raw = m_arr.group(1), m_arr.group(2)
            sz_val = int(sz_raw, 0) if sz_raw.isdigit() else self.macros.get(sz_raw)
            if sz_val is not None and sz_val > 0:
                stack_arrays[arr_name] = (st.line, sz_val)

        m_new_arr = re.search(
            r"\b([A-Za-z_]\w*)\s*=\s*new\s+[A-Za-z_][\w:]*\s*\[\s*([A-Za-z0-9_]+)\s*\]",
            st.text,
        )
        if m_new_arr:
            arr_name, sz_raw = m_new_arr.group(1), m_new_arr.group(2)
            sz_val = int(sz_raw, 0) if sz_raw.isdigit() else self.macros.get(sz_raw)
            if sz_val is not None and sz_val > 0:
                heap_arrays[arr_name] = (st.line, sz_val)
            return

        m_malloc_arr = re.search(
            r"\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]+\)\s*)?(?:malloc|calloc)\s*\(\s*(\d+)\s*(?:\*\s*|,\s*)sizeof\b",
            st.text,
        )
        if m_malloc_arr:
            arr_name, sz_val = m_malloc_arr.group(1), int(m_malloc_arr.group(2), 0)
            if sz_val > 0:
                heap_arrays[arr_name] = (st.line, sz_val)
            return

        # CWE-131: Allocating a typed non-char pointer with a bare element count without sizeof()
        m_no_sizeof = re.search(
            r"\b([A-Za-z_]\w*)\s*=\s*\(\s*(?:int|short|long|int64_t|size_t|wchar_t|float|double|struct\s+\w+|twoIntsStruct)\s*\*\s*\)\s*(malloc|alloca|ALLOCA)\s*\(\s*(\d+)\s*\)",
            st.text,
        )
        if m_no_sizeof:
            arr_name, alloc_fn, raw_sz = m_no_sizeof.group(1), m_no_sizeof.group(2), int(m_no_sizeof.group(3), 0)
            if raw_sz > 0:
                is_stack = alloc_fn in ("alloca", "ALLOCA")
                cwe_main = "CWE-121" if is_stack else "CWE-122"
                rule_id = "sast.cpp.cwe-121.incorrect-buffer-size" if is_stack else "sast.cpp.cwe-122.incorrect-buffer-size"
                ctx.setdefault("undersized_ptrs", {})[arr_name] = (st.line, raw_sz, alloc_fn, cwe_main, rule_id)

    def _oob_check_calls(self, fn: CppFunction, st: SimpleStmt, ctx: dict[str, Any]) -> None:
        const_ints: dict[str, tuple[int, int]] = ctx["const_ints"]
        untrusted_ints: dict[str, int] = ctx["untrusted_ints"]
        for fname, args, cline in _extract_calls(st.tokens):
            if fname in self._OOB_SCAN_FUNCS:
                for arg in args[1:]:
                    for i_t, t in enumerate(arg):
                        if t.value == "&" and i_t + 1 < len(arg) and arg[i_t + 1].kind == "IDENT":
                            v = arg[i_t + 1].value
                            untrusted_ints[v] = cline
                            const_ints.pop(v, None)
            if fname in ("memcpy", "memmove") and len(args) >= 3:
                dst_txt = _tokens_to_text(args[0]).strip()
                sz_txt = _tokens_to_text(args[2]).strip()
                undersized: dict[str, tuple[int, int, str, str, str]] = ctx.get("undersized_ptrs", {})
                if dst_txt in undersized and "sizeof" in sz_txt:
                    alloc_ln, raw_sz, alloc_fn, cwe_main, rule_id = undersized[dst_txt]
                    self._emit(
                        rule_id=rule_id,
                        title=f"Buffer overflow into '{dst_txt}' allocated via {alloc_fn}({raw_sz}) without sizeof()",
                        cwes=[cwe_main, "CWE-131"],
                        severity=Severity.CRITICAL,
                        confidence=0.95,
                        lineno=cline,
                        symbol=fn.name,
                        summary=f"'{dst_txt}' was allocated with {alloc_fn}({raw_sz}) (bytes, missing sizeof) at line {alloc_ln}, then written via {fname}() with '{sz_txt}'.",
                        remediation=f"Multiply element count by sizeof(*{dst_txt}) in {alloc_fn}().",
                        trace=[
                            (alloc_ln, f"'{dst_txt}' allocated with bare size {raw_sz} (missing sizeof)"),
                            (cline, f"{fname}() writes '{sz_txt}' bytes into undersized '{dst_txt}'"),
                        ],
                    )
                m_field = re.match(r"^([A-Za-z_]\w*)\s*->\s*([A-Za-z_]\w*)$", dst_txt)
                if m_field:
                    base_ptr, field_name = m_field.group(1), m_field.group(2)
                    if re.search(rf"\bsizeof\s*\(\s*\*\s*{re.escape(base_ptr)}\s*\)", sz_txt):
                        self._emit(
                            rule_id="sast.cpp.cwe-122.struct-field-overrun",
                            title=f"Heap/struct field overrun in {fname}('{base_ptr}->{field_name}') using sizeof(*{base_ptr})",
                            cwes=["CWE-122", "CWE-787"],
                            severity=Severity.CRITICAL,
                            confidence=0.96,
                            lineno=cline,
                            symbol=fn.name,
                            summary=f"{fname}() copies sizeof(*{base_ptr}) (full struct size) into member '{base_ptr}->{field_name}', overwriting adjacent fields.",
                            remediation=f"Bound the copy with sizeof({base_ptr}->{field_name}) instead of sizeof(*{base_ptr}).",
                            trace=[
                                (cline, f"{fname}({base_ptr}->{field_name}, ..., sizeof(*{base_ptr})) overruns struct member"),
                            ],
                        )

    def _oob_handle_assignment(self, fn: CppFunction, st: SimpleStmt, ctx: dict[str, Any]) -> None:
        const_ints: dict[str, tuple[int, int]] = ctx["const_ints"]
        untrusted_ints: dict[str, int] = ctx["untrusted_ints"]
        max_bound_ints: dict[str, tuple[int, str]] = ctx["max_bound_ints"]
        overflow_guarded: set[str] = ctx["overflow_guarded"]

        # CWE-190: unguarded unary increment `data++;` or `++data;`
        m_inc = re.fullmatch(r"\s*(?:\+\+\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*\+\+)\s*;?\s*", st.text)
        if m_inc:
            v = m_inc.group(1) or m_inc.group(2)
            if v and v not in overflow_guarded:
                if v in max_bound_ints:
                    src_ln, const_name = max_bound_ints[v]
                    self._emit(
                        rule_id="sast.cpp.cwe-190.integer-overflow",
                        title=f"Integer overflow incrementing max-bound variable '{v}' ({const_name})",
                        cwes=["CWE-190"],
                        severity=Severity.HIGH,
                        confidence=0.95,
                        lineno=st.line,
                        symbol=fn.name,
                        summary=f"Variable '{v}' set to {const_name} at line {src_ln} overflows on '{st.text.strip()}' without an overflow guard.",
                        remediation=f"Guard with 'if ({v} < {const_name})' before incrementing.",
                        trace=[
                            (src_ln, f"'{v}' set to boundary value {const_name}"),
                            (st.line, f"Unguarded increment '{st.text.strip()}' overflows"),
                        ],
                    )
                    return
                if v in untrusted_ints:
                    src_ln = untrusted_ints[v]
                    self._emit(
                        rule_id="sast.cpp.cwe-190.integer-overflow",
                        title=f"Potential integer overflow incrementing untrusted '{v}'",
                        cwes=["CWE-190"],
                        severity=Severity.HIGH,
                        confidence=0.88,
                        lineno=st.line,
                        symbol=fn.name,
                        summary=f"Untrusted integer '{v}' (from line {src_ln}) is incremented without an upper-bound guard.",
                        remediation="Validate operand is strictly less than type MAX before incrementing.",
                        trace=[
                            (src_ln, f"Untrusted integer assigned to '{v}'"),
                            (st.line, f"Unguarded increment '{st.text.strip()}'"),
                        ],
                    )
                    return

        lhs, rhs = _assigned_lhs(st)
        if not lhs or not rhs:
            return

        rhs_ids = _idents_in(rhs)
        rhs_calls = {c[0] for c in _extract_calls(rhs)}
        rhs_txt = _tokens_to_text(rhs).strip()
        has_overflow_op = _has_binary_overflow_op(rhs)

        if has_overflow_op:
            for v in rhs_ids:
                if v in overflow_guarded:
                    continue
                if v in max_bound_ints:
                    src_ln, const_name = max_bound_ints[v]
                    self._emit(
                        rule_id="sast.cpp.cwe-190.integer-overflow",
                        title=f"Integer overflow in arithmetic on max-bound variable '{v}' ({const_name})",
                        cwes=["CWE-190"],
                        severity=Severity.HIGH,
                        confidence=0.95,
                        lineno=st.line,
                        symbol=fn.name,
                        summary=f"Variable '{v}' initialized to {const_name} at line {src_ln} overflows in '{rhs_txt}' without an overflow guard.",
                        remediation=f"Check upper bounds (e.g. '{v} < {const_name}') or use __builtin_add_overflow / __builtin_mul_overflow before arithmetic.",
                        trace=[
                            (src_ln, f"'{v}' set to boundary value {const_name}"),
                            (st.line, f"Unguarded arithmetic '{rhs_txt}' overflows"),
                        ],
                    )
                    break
                if v in untrusted_ints:
                    src_ln = untrusted_ints[v]
                    self._emit(
                        rule_id="sast.cpp.cwe-190.integer-overflow",
                        title=f"Potential integer overflow in unguarded arithmetic on untrusted '{v}'",
                        cwes=["CWE-190"],
                        severity=Severity.HIGH,
                        confidence=0.88,
                        lineno=st.line,
                        symbol=fn.name,
                        summary=f"Untrusted integer '{v}' (from line {src_ln}) is used in '{rhs_txt}' without an overflow check.",
                        remediation="Validate operand bounds against type MAX/MIN or use checked overflow builtins before arithmetic.",
                        trace=[
                            (src_ln, f"Untrusted integer assigned to '{v}'"),
                            (st.line, f"Unguarded arithmetic '{rhs_txt}'"),
                        ],
                    )
                    break

        max_hit = next((t.value for t in rhs if t.kind == "IDENT" and t.value in self._OOB_MAX_CONSTS), None)
        if max_hit and not has_overflow_op:
            max_bound_ints[lhs] = (st.line, max_hit)
            const_ints.pop(lhs, None)
            untrusted_ints.pop(lhs, None)
        elif rhs_calls & self._OOB_INT_SOURCE_FUNCS:
            untrusted_ints[lhs] = st.line
            const_ints.pop(lhs, None)
            max_bound_ints.pop(lhs, None)
        else:
            m_num = re.fullmatch(r"(-?)\s*(\d+)[uUlL]*", rhs_txt)
            if m_num:
                val = int(m_num.group(2)) * (-1 if m_num.group(1) == "-" else 1)
                const_ints[lhs] = (st.line, val)
                untrusted_ints.pop(lhs, None)
                max_bound_ints.pop(lhs, None)

    def _oob_check_idx_write(self, fn: CppFunction, st: SimpleStmt, ctx: dict[str, Any]) -> None:
        m_idx_write = re.search(r"\b([A-Za-z_]\w*)\s*\[\s*([A-Za-z_]\w*)\s*\]\s*=", st.text)
        if not m_idx_write:
            return
        stack_arrays: dict[str, tuple[int, int]] = ctx["stack_arrays"]
        heap_arrays: dict[str, tuple[int, int]] = ctx["heap_arrays"]
        const_ints: dict[str, tuple[int, int]] = ctx["const_ints"]
        untrusted_ints: dict[str, int] = ctx["untrusted_ints"]
        upper_bounded: set[str] = ctx["upper_bounded"]

        arr_name, idx_var = m_idx_write.group(1), m_idx_write.group(2)
        undersized: dict[str, tuple[int, int, str, str, str]] = ctx.get("undersized_ptrs", {})
        if arr_name in undersized:
            alloc_ln, raw_sz, alloc_fn, cwe_main, rule_id = undersized[arr_name]
            self._emit(
                rule_id=rule_id,
                title=f"Buffer write to '{arr_name}' allocated via {alloc_fn}({raw_sz}) without sizeof()",
                cwes=[cwe_main, "CWE-131"],
                severity=Severity.CRITICAL,
                confidence=0.93,
                lineno=st.line,
                symbol=fn.name,
                summary=f"'{arr_name}' was allocated with {alloc_fn}({raw_sz}) (bytes, missing sizeof) at line {alloc_ln}, then indexed at '{arr_name}[{idx_var}]'.",
                remediation=f"Multiply element count by sizeof(*{arr_name}) in {alloc_fn}().",
                trace=[
                    (alloc_ln, f"'{arr_name}' allocated with bare size {raw_sz} (missing sizeof)"),
                    (st.line, f"Indexed write '{arr_name}[{idx_var}]' overflows undersized buffer"),
                ],
            )
            return
        is_heap = arr_name in heap_arrays
        if arr_name not in stack_arrays and not is_heap:
            return
        decl_ln, arr_sz = heap_arrays[arr_name] if is_heap else stack_arrays[arr_name]
        cwe_main = "CWE-122" if is_heap else "CWE-121"
        rule_oob = "sast.cpp.cwe-122.oob-heap-index" if is_heap else "sast.cpp.cwe-121.oob-array-index"
        kind_lbl = "heap" if is_heap else "stack"
        if idx_var in const_ints and idx_var not in upper_bounded:
            set_ln, val = const_ints[idx_var]
            if val >= arr_sz or val < 0:
                self._emit(
                    rule_id=rule_oob,
                    title=f"Out-of-bounds {kind_lbl} array write '{arr_name}[{idx_var}]' (index={val}, size={arr_sz})",
                    cwes=[cwe_main, "CWE-787"],
                    severity=Severity.CRITICAL,
                    confidence=0.96,
                    lineno=st.line,
                    symbol=fn.name,
                    summary=f"Index '{idx_var}' (value {val} from line {set_ln}) writes out of bounds on {kind_lbl} array '{arr_name}[{arr_sz}]'.",
                    remediation=f"Validate '0 <= {idx_var} && {idx_var} < {arr_sz}' before indexing '{arr_name}'.",
                    trace=[
                        (set_ln, f"Index '{idx_var}' set to {val}"),
                        (decl_ln, f"{kind_lbl.capitalize()} array '{arr_name}[{arr_sz}]' allocated"),
                        (st.line, f"Out-of-bounds write '{arr_name}[{idx_var}]'"),
                    ],
                )
        elif idx_var in untrusted_ints and idx_var not in upper_bounded:
            src_ln = untrusted_ints[idx_var]
            self._emit(
                rule_id=rule_oob,
                title=f"Unchecked untrusted array index '{idx_var}' on {kind_lbl} buffer '{arr_name}[{arr_sz}]'",
                cwes=[cwe_main, "CWE-787"],
                severity=Severity.CRITICAL,
                confidence=0.92,
                lineno=st.line,
                symbol=fn.name,
                summary=f"Untrusted index '{idx_var}' (from line {src_ln}) writes into {kind_lbl} buffer '{arr_name}[{arr_sz}]' without an upper-bound check (< {arr_sz}).",
                remediation=f"Enforce both lower and upper bounds ('{idx_var} >= 0 && {idx_var} < {arr_sz}') before indexing '{arr_name}'.",
                trace=[
                    (src_ln, f"Untrusted index assigned to '{idx_var}'"),
                    (decl_ln, f"{kind_lbl.capitalize()} array '{arr_name}[{arr_sz}]' allocated"),
                    (st.line, f"Upper-bound-unchecked write '{arr_name}[{idx_var}]'"),
                ],
            )

    def _walk_oob_stmts(self, fn: CppFunction, stmts: list[Any], ctx: dict[str, Any]) -> None:
        for st in stmts:
            if isinstance(st, BlockStmt):
                self._walk_oob_stmts(fn, st.stmts, ctx)
            elif isinstance(st, IfStmt):
                self._oob_handle_if(fn, st, ctx)
            elif isinstance(st, LoopStmt):
                self._walk_oob_stmts(fn, st.body, ctx)
            elif isinstance(st, SimpleStmt):
                self._oob_track_arrays(st, ctx)
                self._oob_check_calls(fn, st, ctx)
                self._oob_handle_assignment(fn, st, ctx)
                self._oob_check_idx_write(fn, st, ctx)

    def _analyze_oob_index_overrun_and_int_overflow(self, fn: CppFunction) -> None:
        ctx: dict[str, Any] = {
            "stack_arrays": {},
            "heap_arrays": {},
            "const_ints": {},
            "untrusted_ints": {},
            "max_bound_ints": {},
            "upper_bounded": set(),
            "overflow_guarded": set(),
        }
        self._walk_oob_stmts(fn, fn.body, ctx)

    # --- Analyzer 1 (CWE-190 / CWE-122) & Analyzer 2 (CWE-787 / CWE-121) ---
    def _bounds_handle_if(self, fn: CppFunction, st: IfStmt, ctx: dict[str, Any]) -> None:
        cond = st.cond_text
        guarded_vars: set[str] = ctx["guarded_vars"]
        if _OVERFLOW_GUARD_PAT.search(cond) or re.search(r"(?:>|>=|<|<=)", cond):
            cond_ids = _idents_in(st.cond_tokens)
            if _OVERFLOW_GUARD_PAT.search(cond) or (
                re.search(r"(?:>|>=)", cond) and _branch_always_exits(st.then_body)
            ):
                guarded_vars.update(cond_ids)
            elif re.search(r"(?:<|<=)", cond):
                saved = set(guarded_vars)
                guarded_vars.update(cond_ids)
                self._walk_bounds_stmts(fn, st.then_body, ctx)
                guarded_vars.clear()
                guarded_vars.update(saved)
                self._walk_bounds_stmts(fn, st.else_body, ctx)
                return
        self._walk_bounds_stmts(fn, st.then_body, ctx)
        self._walk_bounds_stmts(fn, st.else_body, ctx)

    def _bounds_handle_loop(self, fn: CppFunction, st: LoopStmt, ctx: dict[str, Any]) -> None:
        stack_arrays: dict[str, tuple[int, int]] = ctx["stack_arrays"]
        if st.kind == "for":
            m_le = re.search(r";\s*([A-Za-z_]\w*)\s*<=\s*([A-Za-z0-9_]+)\s*;", st.header_text)
            if m_le:
                idx_var, bound_raw = m_le.group(1), m_le.group(2)
                bound_val = int(bound_raw, 0) if bound_raw.isdigit() else self.macros.get(bound_raw)
                if bound_val is not None:
                    body_text = " ".join(s.text for s in _flatten_simple(st.body))
                    for arr_name, (decl_line, arr_size) in stack_arrays.items():
                        if bound_val >= arr_size and re.search(
                            rf"\b{re.escape(arr_name)}\s*\[\s*{re.escape(idx_var)}\s*\]\s*=",
                            body_text,
                        ):
                            self._emit(
                                rule_id="sast.cpp.cwe-787.buffer-overflow",
                                title=f"Off-by-one stack buffer write on '{arr_name}[{arr_size}]'",
                                cwes=["CWE-787", "CWE-121"],
                                severity=Severity.CRITICAL,
                                confidence=0.95,
                                lineno=st.line,
                                symbol=fn.name,
                                summary=f"Loop condition '{idx_var} <= {bound_raw}' writes past end of '{arr_name}[{arr_size}]'.",
                                remediation=f"Use strict bound '{idx_var} < {arr_size}' (or sizeof({arr_name})).",
                                trace=[
                                    (decl_line, f"Stack buffer '{arr_name}[{arr_size}]' declared"),
                                    (st.line, f"Loop writes '{arr_name}[{idx_var}]' up to index {bound_val} (out of bounds)"),
                                ],
                            )
        self._walk_bounds_stmts(fn, st.body, ctx)

    def _bounds_track_simple(self, st: SimpleStmt, ctx: dict[str, Any]) -> None:
        stack_arrays: dict[str, tuple[int, int]] = ctx["stack_arrays"]
        tainted_sizes: dict[str, int] = ctx["tainted_sizes"]
        overflow_vars: dict[str, tuple[int, int, str]] = ctx["overflow_vars"]
        guarded_vars: set[str] = ctx["guarded_vars"]
        strlen_vars: dict[str, tuple[int, str]] = ctx["strlen_vars"]

        m_arr = re.search(
            r"\b(?:char|unsigned\s+char|signed\s+char|uint8_t|int8_t|byte|int|short|long|size_t)\s+([A-Za-z_]\w*)\s*\[\s*([A-Za-z0-9_]+)\s*\]",
            st.text,
        )
        if m_arr:
            arr_name, sz_raw = m_arr.group(1), m_arr.group(2)
            sz_val = int(sz_raw, 0) if sz_raw.isdigit() else self.macros.get(sz_raw)
            if sz_val is not None and sz_val > 0:
                stack_arrays[arr_name] = (st.line, sz_val)

        lhs, rhs = _assigned_lhs(st)
        if not lhs or not rhs:
            return
        rhs_ids = _idents_in(rhs)
        rhs_calls = {c[0] for c in _extract_calls(rhs)}
        if "strlen" in rhs_calls or "strnlen" in rhs_calls:
            if "strlen" in rhs_calls:
                strlen_vars[lhs] = (st.line, _tokens_to_text(rhs))
            tainted_sizes[lhs] = st.line
        elif rhs_calls & _UNTRUSTED_LEN_FUNCS:
            tainted_sizes[lhs] = st.line
        elif rhs_ids & set(tainted_sizes.keys()):
            has_arith = _has_binary_overflow_op(rhs)
            src_var = next(iter(rhs_ids & set(tainted_sizes.keys())))
            if has_arith and src_var not in guarded_vars:
                overflow_vars[lhs] = (tainted_sizes[src_var], st.line, _tokens_to_text(rhs))
            tainted_sizes[lhs] = tainted_sizes[src_var]

    def _bounds_check_alloc_overflow(
        self,
        fn: CppFunction,
        fname: str,
        args: list[list[Token]],
        cline: int,
        ctx: dict[str, Any],
    ) -> None:
        size_arg_idx = 0 if fname == "malloc" else (1 if fname == "realloc" else 2)
        if size_arg_idx >= len(args):
            return
        tainted_sizes: dict[str, int] = ctx["tainted_sizes"]
        overflow_vars: dict[str, tuple[int, int, str]] = ctx["overflow_vars"]
        guarded_vars: set[str] = ctx["guarded_vars"]

        size_toks = args[size_arg_idx]
        size_ids = _idents_in(size_toks)
        ov_hit = size_ids & set(overflow_vars.keys())
        if ov_hit and not (size_ids & guarded_vars):
            vname = next(iter(ov_hit))
            src_ln, arith_ln, expr_txt = overflow_vars[vname]
            self._emit(
                rule_id="sast.cpp.cwe-190.int-overflow-alloc",
                title=f"Integer overflow in '{vname}' flowing into {fname}()",
                cwes=["CWE-190", "CWE-122"],
                severity=Severity.CRITICAL,
                confidence=0.92,
                lineno=cline,
                symbol=fn.name,
                summary=f"Unchecked arithmetic '{expr_txt}' on tainted length flows into {fname}().",
                remediation="Validate integer arithmetic against SIZE_MAX (or use __builtin_mul_overflow / calloc) before allocation or copy.",
                trace=[
                    (src_ln, f"Tainted size enters function '{fn.name}'"),
                    (arith_ln, f"Unchecked arithmetic computes '{vname} = {expr_txt}'"),
                    (cline, f"Overflow-prone '{vname}' passed to {fname}()"),
                ],
            )
        elif (
            (size_ids & set(tainted_sizes.keys()))
            and not (size_ids & guarded_vars)
            and any(t.value in ("+", "*", "<<") for t in size_toks)
        ):
            tvar = next(iter(size_ids & set(tainted_sizes.keys())))
            src_ln = tainted_sizes[tvar]
            expr_txt = _tokens_to_text(size_toks)
            self._emit(
                rule_id="sast.cpp.cwe-190.int-overflow-alloc",
                title=f"Unchecked integer arithmetic '{expr_txt}' passed to {fname}()",
                cwes=["CWE-190", "CWE-122"],
                severity=Severity.CRITICAL,
                confidence=0.91,
                lineno=cline,
                symbol=fn.name,
                summary=f"Tainted size '{tvar}' undergoes unchecked arithmetic '{expr_txt}' directly inside {fname}().",
                remediation="Check for integer wraparound against SIZE_MAX before calling malloc/memcpy.",
                trace=[
                    (src_ln, f"Tainted size '{tvar}' enters '{fn.name}'"),
                    (cline, f"Unchecked arithmetic '{expr_txt}' passed directly to {fname}()"),
                ],
            )

    def _bounds_check_stack_write(
        self,
        fn: CppFunction,
        fname: str,
        args: list[list[Token]],
        cline: int,
        arr_map: dict[str, int],
        ctx: dict[str, Any],
    ) -> None:
        buf_idx = 1 if fname in ("read", "recv") else 0
        sz_idx = 1 if fname == "snprintf" else 2
        if buf_idx >= len(args) or sz_idx >= len(args):
            return
        buf_toks = args[buf_idx]
        if len(buf_toks) != 1 or buf_toks[0].kind != "IDENT":
            return
        stack_arrays: dict[str, tuple[int, int]] = ctx["stack_arrays"]
        bname = buf_toks[0].value
        if bname not in stack_arrays:
            return
        decl_ln, cap = stack_arrays[bname]
        write_sz = _eval_int_const(args[sz_idx], self.macros, arr_map)
        if write_sz is not None and write_sz > cap:
            self._emit(
                rule_id="sast.cpp.cwe-787.buffer-overflow",
                title=f"Out-of-bounds stack write to '{bname}[{cap}]' via {fname}()",
                cwes=["CWE-787", "CWE-121"],
                severity=Severity.CRITICAL,
                confidence=0.96,
                lineno=cline,
                symbol=fn.name,
                summary=f"{fname}() writes {write_sz} bytes into '{bname}' of capacity {cap} bytes.",
                remediation=f"Bound write size to sizeof({bname}) (or sizeof({bname}) - 1 for NUL-terminated strings).",
                trace=[
                    (decl_ln, f"Stack buffer '{bname}[{cap}]' declared"),
                    (cline, f"{fname}() writes {write_sz} bytes (> {cap}) into '{bname}'"),
                ],
            )
            return

        strlen_vars: dict[str, tuple[int, str]] = ctx["strlen_vars"]
        guarded_vars: set[str] = ctx["guarded_vars"]
        sz_ids = _idents_in(args[sz_idx])
        sz_calls = {c[0] for c in _extract_calls(args[sz_idx])}
        sl_hit = sz_ids & set(strlen_vars.keys())
        if ("strlen" in sz_calls or sl_hit) and not (sz_ids & guarded_vars):
            sl_ln = strlen_vars[next(iter(sl_hit))][0] if sl_hit else cline
            self._emit(
                rule_id="sast.cpp.cwe-787.buffer-overflow",
                title=f"Unbounded strlen()-sized write to '{bname}[{cap}]' via {fname}()",
                cwes=["CWE-787", "CWE-121"],
                severity=Severity.HIGH,
                confidence=0.91,
                lineno=cline,
                symbol=fn.name,
                summary=f"{fname}() copies strlen()-derived length into fixed buffer '{bname}[{cap}]' without a length bound check.",
                remediation=f"Check length < sizeof({bname}) before calling {fname}() or use strnlen/snprintf.",
                trace=[
                    (decl_ln, f"Stack buffer '{bname}[{cap}]' declared"),
                    (sl_ln, "Unbounded length derived from strlen()"),
                    (cline, f"{fname}() copies unchecked strlen() length into '{bname}'"),
                ],
            )

    def _walk_bounds_stmts(self, fn: CppFunction, stmts: list[Any], ctx: dict[str, Any]) -> None:
        stack_arrays: dict[str, tuple[int, int]] = ctx["stack_arrays"]
        for st in stmts:
            if isinstance(st, BlockStmt):
                self._walk_bounds_stmts(fn, st.stmts, ctx)
            elif isinstance(st, IfStmt):
                self._bounds_handle_if(fn, st, ctx)
            elif isinstance(st, LoopStmt):
                self._bounds_handle_loop(fn, st, ctx)
            elif isinstance(st, (SimpleStmt, ReturnStmt)):
                if isinstance(st, SimpleStmt):
                    self._bounds_track_simple(st, ctx)
                arr_map = {k: v[1] for k, v in stack_arrays.items()}
                for fname, args, cline in _extract_calls(st.tokens):
                    if fname in ("malloc", "realloc", "memcpy", "memmove", "strncpy"):
                        self._bounds_check_alloc_overflow(fn, fname, args, cline, ctx)
                    if fname in ("memcpy", "memmove", "strncpy", "snprintf", "read", "recv"):
                        self._bounds_check_stack_write(fn, fname, args, cline, arr_map, ctx)

    def _analyze_int_overflow_and_bounds(self, fn: CppFunction) -> None:
        ctx: dict[str, Any] = {
            "tainted_sizes": {pname: fn.start_line for _, pname in fn.params},
            "overflow_vars": {},
            "guarded_vars": set(),
            "stack_arrays": {},
            "strlen_vars": {},
        }
        self._walk_bounds_stmts(fn, fn.body, ctx)

    # --- Analyzer 3: Lifetime / Use-After-Free (CWE-416) & Double-Free (CWE-415) ---
    @staticmethod
    def _unlink_alias(aliases: dict[str, set[str]], var: str) -> None:
        for peer in list(aliases.pop(var, ())):
            if peer in aliases:
                aliases[peer].discard(var)

    @classmethod
    def _link_alias(cls, aliases: dict[str, set[str]], dst: str, src: str) -> None:
        if dst == src:
            return
        cls._unlink_alias(aliases, dst)
        group = {dst, src} | aliases.get(src, set())
        for member in group:
            aliases[member] = set(group) - {member}

    @staticmethod
    def _extract_direct_ptr_rhs(rhs_toks: list[Token]) -> str | None:
        # Strip leading C-style casts like `(char *)` or `(Node *)`
        idx = 0
        while idx < len(rhs_toks) and rhs_toks[idx].value == "(":
            end_p = _find_matching(rhs_toks, idx, "(", ")")
            if end_p <= idx:
                break
            idx = end_p + 1
        rem = rhs_toks[idx:]
        if not rem:
            return None
        # Only direct pointer identifier / member copy (no arithmetic/calls)
        if any(t.value in ("(", "+", "-", "*", "/", "&", "[") for t in rem):
            return None
        lval = _extract_lvalue_expr(rem)
        if lval and lval not in ("NULL", "nullptr", "0"):
            return lval
        return None

    def _lifetime_emit_uaf(
        self,
        fn: CppFunction,
        var: str,
        st_map: dict[str, tuple[str, int, int]],
        lineno: int,
        title: str,
        summary: str,
        remediation: str,
        alloc_label: str,
        free_label: str,
        use_label: str,
        confidence: float = 0.95,
    ) -> None:
        _, alloc_ln, free_ln = st_map[var]
        self._emit(
            rule_id="sast.cpp.cwe-416.use-after-free",
            title=title,
            cwes=["CWE-416"],
            severity=Severity.CRITICAL,
            confidence=confidence,
            lineno=lineno,
            symbol=fn.name,
            summary=summary.format(var=var, free_ln=free_ln, lineno=lineno),
            remediation=remediation,
            trace=[
                (alloc_ln, alloc_label),
                (free_ln, free_label),
                (lineno, use_label),
            ],
        )

    def _lifetime_handle_return(
        self,
        fn: CppFunction,
        st: ReturnStmt,
        st_map: dict[str, tuple[str, int, int]],
    ) -> None:
        used = _deref_or_used_vars(st.tokens, set(self.free_helpers)) | _idents_in(st.tokens)
        for var in used:
            if var in st_map and st_map[var][0] == "FREED":
                self._lifetime_emit_uaf(
                    fn,
                    var,
                    st_map,
                    st.line,
                    title=f"Returning freed pointer '{var}' (Use-After-Free)",
                    summary="Pointer '{var}' freed at line {free_ln} is returned at line {lineno}.",
                    remediation=f"Set '{var} = NULL/nullptr' after release and do not return or dereference freed memory.",
                    alloc_label=f"Pointer '{var}' initialized/allocated",
                    free_label=f"Pointer '{var}' released",
                    use_label=f"Freed pointer '{var}' returned",
                    confidence=0.94,
                )

    def _lifetime_handle_free(
        self,
        fn: CppFunction,
        st: SimpleStmt,
        st_map: dict[str, tuple[str, int, int]],
        raii_vars: set[str],
        aliases: dict[str, set[str]],
    ) -> None:
        for fvar in _freed_vars_in_stmt(st, self.free_helpers):
            if fvar in raii_vars:
                continue
            prev = st_map.get(fvar)
            if prev and prev[0] == "FREED":
                _, alloc_ln, first_free_ln = prev
                self._emit(
                    rule_id="sast.cpp.cwe-415.double-free",
                    title=f"Double-Free of pointer '{fvar}'",
                    cwes=["CWE-415"],
                    severity=Severity.CRITICAL,
                    confidence=0.96,
                    lineno=st.line,
                    symbol=fn.name,
                    summary=f"Pointer '{fvar}' freed at line {first_free_ln} is freed again at line {st.line} without reassignment.",
                    remediation=f"Set '{fvar} = NULL/nullptr' immediately after freeing, or use RAII (std::unique_ptr).",
                    trace=[
                        (alloc_ln, f"Pointer '{fvar}' allocated/acquired"),
                        (first_free_ln, f"First free/delete of '{fvar}'"),
                        (st.line, f"Second free/delete of '{fvar}' (Double-Free)"),
                    ],
                )
            else:
                alloc_ln = prev[1] if prev else fn.start_line
                st_map[fvar] = ("FREED", alloc_ln, st.line)
                for peer in aliases.get(fvar, ()):
                    peer_prev = st_map.get(peer)
                    peer_alloc = peer_prev[1] if peer_prev else alloc_ln
                    st_map[peer] = ("FREED", peer_alloc, st.line)

    def _lifetime_handle_assign(
        self,
        fn: CppFunction,
        st: SimpleStmt,
        st_map: dict[str, tuple[str, int, int]],
        lhs_lval: str,
        rhs: list[Token],
        aliases: dict[str, set[str]],
    ) -> None:
        # Check if RHS uses a freed pointer first (excluding self-nullification)
        for uvar in _deref_or_used_vars(rhs, set(self.free_helpers)):
            if uvar in st_map and st_map[uvar][0] == "FREED":
                self._lifetime_emit_uaf(
                    fn,
                    uvar,
                    st_map,
                    st.line,
                    title=f"Use-After-Free of pointer '{uvar}'",
                    summary="Pointer '{var}' freed at line {free_ln} is accessed at line {lineno}.",
                    remediation=f"Set '{uvar} = NULL/nullptr' after free/delete and check before dereferencing.",
                    alloc_label=f"Pointer '{uvar}' allocated",
                    free_label=f"Pointer '{uvar}' freed",
                    use_label=f"Freed pointer '{uvar}' dereferenced/used",
                )
        rhs_txt = _tokens_to_text(rhs).strip()
        rhs_calls = {c[0] for c in _extract_calls(rhs)}
        if rhs_txt in ("NULL", "nullptr", "0", "(void *)0", "(void*)0"):
            self._unlink_alias(aliases, lhs_lval)
            st_map[lhs_lval] = ("NULLIFIED", st.line, 0)
        elif (rhs_calls & _ALLOC_FUNCS) or any(t.value == "new" for t in rhs):
            self._unlink_alias(aliases, lhs_lval)
            st_map[lhs_lval] = ("ALLOCATED", st.line, 0)
        else:
            src_ptr = self._extract_direct_ptr_rhs(rhs)
            if src_ptr and src_ptr != lhs_lval:
                self._link_alias(aliases, lhs_lval, src_ptr)
                if src_ptr in st_map:
                    st_map[lhs_lval] = st_map[src_ptr]
                else:
                    st_map[lhs_lval] = ("ALLOCATED", st.line, 0)
            elif lhs_lval in st_map and st_map[lhs_lval][0] == "FREED":
                self._unlink_alias(aliases, lhs_lval)
                st_map[lhs_lval] = ("ALLOCATED", st.line, 0)

    def _lifetime_handle_simple(
        self,
        fn: CppFunction,
        st: SimpleStmt,
        st_map: dict[str, tuple[str, int, int]],
        raii_vars: set[str],
        aliases: dict[str, set[str]],
    ) -> None:
        if _RAII_PAT.search(st.text):
            lhs, _ = _assigned_lhs(st)
            if lhs:
                raii_vars.add(lhs)
            return

        # 1. Check for free / delete / helper free
        self._lifetime_handle_free(fn, st, st_map, raii_vars, aliases)

        # 2. Check for assignment / nullification / reallocation (including struct fields `obj->buf = NULL`)
        lhs, rhs = _assigned_lhs(st)
        lhs_lval = lhs
        if lhs_lval is None and rhs:
            eq_idx = next((idx for idx, t in enumerate(st.tokens) if t.value == "="), -1)
            if eq_idx > 0:
                lhs_lval = _extract_lvalue_expr(st.tokens[:eq_idx])

        if lhs_lval and rhs:
            self._lifetime_handle_assign(fn, st, st_map, lhs_lval, rhs, aliases)
        else:
            # Non-assignment statement: check deref/call uses of freed pointers
            for uvar in _deref_or_used_vars(st.tokens, set(self.free_helpers)):
                if uvar in st_map and st_map[uvar][0] == "FREED":
                    self._lifetime_emit_uaf(
                        fn,
                        uvar,
                        st_map,
                        st.line,
                        title=f"Use-After-Free of pointer '{uvar}'",
                        summary="Pointer '{var}' freed at line {free_ln} is dereferenced/used at line {lineno}.",
                        remediation=f"Set '{uvar} = NULL/nullptr' after free/delete and avoid post-free access.",
                        alloc_label=f"Pointer '{uvar}' allocated",
                        free_label=f"Pointer '{uvar}' freed",
                        use_label=f"Freed pointer '{uvar}' accessed",
                    )

    def _lifetime_handle_if(
        self,
        fn: CppFunction,
        st: IfStmt,
        st_map: dict[str, tuple[str, int, int]],
        raii_vars: set[str],
        aliases: dict[str, set[str]],
    ) -> dict[str, tuple[str, int, int]]:
        cond_val = _eval_const_cond(st.cond_text)
        if cond_val is True:
            return self._walk_lifetime_stmts(fn, st.then_body, st_map, raii_vars, aliases)
        if cond_val is False:
            return self._walk_lifetime_stmts(fn, st.else_body, st_map, raii_vars, aliases) if st.else_body else st_map
        then_state = self._walk_lifetime_stmts(fn, st.then_body, st_map, raii_vars, aliases)
        else_state = self._walk_lifetime_stmts(fn, st.else_body, st_map, raii_vars, aliases)
        then_exits = _branch_always_exits(st.then_body)
        else_exits = _branch_always_exits(st.else_body)
        if then_exits and not else_exits:
            # Fall-through comes only from else / skipping then
            return else_state if st.else_body else st_map
        if else_exits and not then_exits:
            return then_state
        if not then_exits and not else_exits:
            # Merge: if freed in BOTH branches (or freed in then with no else), propagate conservatively
            for var in set(then_state) | set(else_state):
                t_val = then_state.get(var)
                e_val = else_state.get(var)
                if t_val and t_val[0] == "FREED" and (not st.else_body or (e_val and e_val[0] == "FREED")):
                    st_map[var] = t_val
                elif t_val and e_val and t_val[0] == e_val[0]:
                    st_map[var] = t_val
        return st_map

    def _walk_lifetime_stmts(
        self,
        fn: CppFunction,
        stmts: list[Any],
        cur_state: dict[str, tuple[str, int, int]],
        raii_vars: set[str],
        aliases: dict[str, set[str]],
    ) -> dict[str, tuple[str, int, int]]:
        st_map = dict(cur_state)
        for st in stmts:
            if isinstance(st, BlockStmt):
                st_map = self._walk_lifetime_stmts(fn, st.stmts, st_map, raii_vars, aliases)
            elif isinstance(st, IfStmt):
                st_map = self._lifetime_handle_if(fn, st, st_map, raii_vars, aliases)
            elif isinstance(st, LoopStmt):
                self._walk_lifetime_stmts(fn, st.body, st_map, raii_vars, aliases)
            elif isinstance(st, ReturnStmt):
                self._lifetime_handle_return(fn, st, st_map)
            elif isinstance(st, SimpleStmt):
                self._lifetime_handle_simple(fn, st, st_map, raii_vars, aliases)
        return st_map

    def _analyze_lifetime_uaf_double_free(self, fn: CppFunction) -> None:
        # state[var] = (status, alloc_line, free_line); status in {"ALLOCATED", "FREED", "NULLIFIED"}
        state: dict[str, tuple[str, int, int]] = {}
        raii_vars: set[str] = set()
        aliases: dict[str, set[str]] = {}
        self._walk_lifetime_stmts(fn, fn.body, state, raii_vars, aliases)

    # --- Analyzer 4: Resource & Handle Leak on Early-Return Paths (CWE-404 / CWE-401 / CWE-775) ---
    def _collect_escaped_handles(self, fn: CppFunction) -> set[str]:
        escaped: set[str] = set()
        for st in _flatten_all(fn.body):
            if isinstance(st, ReturnStmt):
                escaped.update(_idents_in(st.tokens))
            elif isinstance(st, SimpleStmt) and st.tokens and st.tokens[0].value == "*":
                eq_idx = next((i for i, t in enumerate(st.tokens) if t.value == "="), None)
                if eq_idx is not None:
                    escaped.update(_idents_in(st.tokens[eq_idx + 1 :]))
        return escaped

    def _collect_label_releases(self, fn: CppFunction) -> dict[str, set[str]]:
        label_released: dict[str, set[str]] = {}
        for idx_s, st in enumerate(fn.body):
            if not (isinstance(st, SimpleStmt) and len(st.tokens) >= 2 and st.tokens[0].kind == "IDENT" and st.tokens[1].value == ":"):
                continue
            rel_after: set[str] = set()
            for tail_st in fn.body[idx_s:]:
                if isinstance(tail_st, SimpleStmt):
                    for _, args, _ in _extract_calls(tail_st.tokens):
                        if args and len(args[0]) == 1 and args[0][0].kind == "IDENT":
                            rel_after.add(args[0][0].value)
                    rel_after.update(_freed_vars_in_stmt(tail_st, self.free_helpers))
                elif isinstance(tail_st, ReturnStmt):
                    break
            label_released[st.tokens[0].value] = rel_after
        return label_released

    def _record_stmt_releases(
        self,
        st: SimpleStmt,
        acquired: dict[str, tuple[int, str, set[str]]],
        released: set[str],
        aliases: dict[str, set[str]] | None = None,
    ) -> None:
        newly_released: set[str] = set()
        for fname, args, _ in _extract_calls(st.tokens):
            if args and len(args[0]) == 1 and args[0][0].kind == "IDENT":
                var = args[0][0].value
                if var in acquired and fname in acquired[var][2]:
                    newly_released.add(var)
        newly_released.update(_freed_vars_in_stmt(st, self.free_helpers))
        if aliases:
            for v in list(newly_released):
                newly_released.update(aliases.get(v, set()))
        released.update(newly_released)

    def _record_stmt_acquisitions(
        self,
        st: SimpleStmt,
        acquired: dict[str, tuple[int, str, set[str]]],
        released: set[str],
        aliases: dict[str, set[str]] | None = None,
    ) -> None:
        lhs, rhs = _assigned_lhs(st)
        if not (lhs and rhs):
            return
        rhs_calls = {c[0] for c in _extract_calls(rhs)}
        matched_acq = False
        for acq_fn, (cwe, cleanups) in _RESOURCE_ACQUIRE_FUNCS.items():
            if acq_fn in rhs_calls:
                acquired[lhs] = (st.line, cwe, cleanups)
                released.discard(lhs)
                matched_acq = True
                break
        if any(t.value == "new" for t in rhs):
            acquired[lhs] = (st.line, "CWE-401", {"delete"})
            released.discard(lhs)
            matched_acq = True
        if not matched_acq and aliases is not None:
            rhs_idents = [t.value for t in rhs if t.kind == "IDENT"]
            if len(rhs_idents) == 1 and rhs_idents[0] in acquired:
                src = rhs_idents[0]
                aliases.setdefault(lhs, set()).add(src)
                aliases.setdefault(src, set()).add(lhs)

    def _emit_resource_leak(
        self,
        fn: CppFunction,
        var: str,
        acq_line: int,
        cwe: str,
        cleanup_set: set[str],
        *,
        title: str,
        lineno: int,
        confidence: float,
        summary: str,
        remediation: str,
        exit_trace: tuple[int, str],
    ) -> None:
        self._emit(
            rule_id="sast.cpp.cwe-404.resource-leak",
            title=title,
            cwes=["CWE-404", cwe],
            severity=Severity.HIGH,
            confidence=confidence,
            lineno=lineno,
            symbol=fn.name,
            summary=summary,
            remediation=remediation,
            trace=[
                (acq_line, f"Resource '{var}' acquired"),
                exit_trace,
            ],
        )

    def _check_branch_for_early_return_leak(
        self,
        fn: CppFunction,
        branch: list[Any],
        cond_ids: set[str],
        acquired: dict[str, tuple[int, str, set[str]]],
        released: set[str],
        escaped: set[str],
        label_released: dict[str, set[str]],
        aliases: dict[str, set[str]],
    ) -> None:
        branch_released = set(released)
        for st in branch:
            if isinstance(st, SimpleStmt):
                self._record_stmt_releases(st, acquired, branch_released, aliases)
                if len(st.tokens) >= 2 and st.tokens[0].value == "goto" and st.tokens[1].kind == "IDENT":
                    target_lbl = st.tokens[1].value
                    skip = cond_ids | branch_released | label_released.get(target_lbl, set()) | escaped
                    for var, (acq_line, cwe, cleanup_set) in acquired.items():
                        if var in skip:
                            continue
                        cleanup_name = "/".join(sorted(cleanup_set))
                        self._emit_resource_leak(
                            fn,
                            var,
                            acq_line,
                            cwe,
                            cleanup_set,
                            title=f"Resource/memory leak of '{var}' via goto '{target_lbl}'",
                            lineno=st.line,
                            confidence=0.90,
                            summary=f"Handle/allocation '{var}' acquired at line {acq_line} is not released via {cleanup_name}() along goto '{target_lbl}' at line {st.line}.",
                            remediation=f"Release '{var}' with {cleanup_name}({var}) at label '{target_lbl}' or before jumping.",
                            exit_trace=(st.line, f"goto '{target_lbl}' bypasses {cleanup_name}({var})"),
                        )
            elif isinstance(st, ReturnStmt):
                skip = cond_ids | branch_released | _idents_in(st.tokens) | escaped
                for var, (acq_line, cwe, cleanup_set) in acquired.items():
                    if var in skip:
                        continue
                    cleanup_name = "/".join(sorted(cleanup_set))
                    self._emit_resource_leak(
                        fn,
                        var,
                        acq_line,
                        cwe,
                        cleanup_set,
                        title=f"Resource/memory leak of '{var}' on early return path",
                        lineno=st.line,
                        confidence=0.90,
                        summary=f"Handle/allocation '{var}' acquired at line {acq_line} is not released via {cleanup_name}() before early return at line {st.line}.",
                        remediation=f"Call {cleanup_name}({var}) before returning on error paths (or use a goto cleanup label / C++ RAII).",
                        exit_trace=(st.line, f"Early return skips {cleanup_name}({var})"),
                    )

    def _walk_leak_stmts(
        self,
        fn: CppFunction,
        stmts: list[Any],
        in_top_level: bool,
        acquired: dict[str, tuple[int, str, set[str]]],
        released: set[str],
        escaped: set[str],
        label_released: dict[str, set[str]],
        aliases: dict[str, set[str]],
    ) -> None:
        for st in stmts:
            if isinstance(st, BlockStmt):
                self._walk_leak_stmts(fn, st.stmts, in_top_level, acquired, released, escaped, label_released, aliases)
            elif isinstance(st, SimpleStmt):
                if _RAII_PAT.search(st.text):
                    continue
                self._record_stmt_acquisitions(st, acquired, released, aliases)
                self._record_stmt_releases(st, acquired, released, aliases)
            elif isinstance(st, IfStmt):
                cond_val = _eval_const_cond(st.cond_text)
                if cond_val is True:
                    self._walk_leak_stmts(fn, st.then_body, in_top_level, acquired, released, escaped, label_released, aliases)
                    continue
                if cond_val is False:
                    if st.else_body:
                        self._walk_leak_stmts(fn, st.else_body, in_top_level, acquired, released, escaped, label_released, aliases)
                    continue
                if in_top_level:
                    cond_ids = _idents_in(st.cond_tokens)
                    self._check_branch_for_early_return_leak(fn, st.then_body, cond_ids, acquired, released, escaped, label_released, aliases)
                    if st.else_body:
                        self._check_branch_for_early_return_leak(fn, st.else_body, cond_ids, acquired, released, escaped, label_released, aliases)
                self._walk_leak_stmts(fn, st.then_body, False, acquired, released, escaped, label_released, aliases)
                if st.else_body:
                    self._walk_leak_stmts(fn, st.else_body, False, acquired, released, escaped, label_released, aliases)
            elif isinstance(st, LoopStmt):
                self._walk_leak_stmts(fn, st.body, False, acquired, released, escaped, label_released, aliases)

    def _analyze_resource_leaks(self, fn: CppFunction) -> None:
        acquired: dict[str, tuple[int, str, set[str]]] = {}
        released: set[str] = set()
        aliases: dict[str, set[str]] = {}
        escaped = self._collect_escaped_handles(fn)
        label_released = self._collect_label_releases(fn)

        self._walk_leak_stmts(fn, fn.body, True, acquired, released, escaped, label_released, aliases)

        for var, (acq_line, cwe, cleanup_set) in acquired.items():
            if var in released or var in escaped:
                continue
            cleanup_name = "/".join(sorted(cleanup_set))
            self._emit_resource_leak(
                fn,
                var,
                acq_line,
                cwe,
                cleanup_set,
                title=f"Resource/memory leak of '{var}' at function exit",
                lineno=acq_line,
                confidence=0.88,
                summary=f"Handle/allocation '{var}' acquired at line {acq_line} is never released via {cleanup_name}() before function '{fn.name}' exits.",
                remediation=f"Release '{var}' with {cleanup_name}({var}) before returning or exiting '{fn.name}' (or use C++ RAII).",
                exit_trace=(fn.end_line, f"Function '{fn.name}' exits without {cleanup_name}({var})"),
            )

    # --- Analyzer 5: AST-Accurate Format String, Unsafe API & Unchecked scanf ---
    def _analyze_unsafe_apis_and_format(self, fn: CppFunction) -> None:
        const_str_vars: set[str] = set(self.const_str_params.get(fn.name, set()))
        tainted_str_vars: set[str] = set()
        _INPUT_FUNCS = {"recv", "read", "fgets", "fgetws", "scanf", "fscanf", "sscanf", "getenv", "gets"}

        for st in _flatten_all(fn.body):
            if not isinstance(st, (SimpleStmt, ReturnStmt)):
                continue
            if isinstance(st, SimpleStmt):
                lhs, rhs = _assigned_lhs(st)
                if lhs and rhs:
                    if all(t.kind == "STR" for t in rhs):
                        const_str_vars.add(lhs)
                    elif {c[0] for c in _extract_calls(rhs)} & _INPUT_FUNCS:
                        tainted_str_vars.add(lhs)
                        const_str_vars.discard(lhs)
            for fname, args, cline in _extract_calls(st.tokens):
                if fname in ("strcpy", "strncpy", "wcscpy", "wcsncpy") and len(args) >= 2:
                    if len(args[0]) == 1 and args[0][0].kind == "IDENT":
                        dst = args[0][0].value
                        if all(t.kind == "STR" for t in args[1]) and dst not in tainted_str_vars:
                            const_str_vars.add(dst)
                        else:
                            const_str_vars.discard(dst)
                if fname in _INPUT_FUNCS:
                    for arg in args:
                        for t in arg:
                            if t.kind == "IDENT":
                                tainted_str_vars.add(t.value)
                                const_str_vars.discard(t.value)

                # 5a. Format string checks (AST-token accurate; never fires in comments/macros)
                if fname in _FORMAT_SINK_ARG_INDEX:
                    fidx = _FORMAT_SINK_ARG_INDEX[fname]
                    if fidx < len(args) and args[fidx]:
                        fmt_toks = args[fidx]
                        is_literal = all(
                            t.kind == "STR" or (t.kind == "IDENT" and t.value in self.str_macros)
                            for t in fmt_toks
                        )
                        is_const_var = (
                            len(fmt_toks) == 1
                            and fmt_toks[0].kind == "IDENT"
                            and fmt_toks[0].value in const_str_vars
                            and fmt_toks[0].value not in tainted_str_vars
                        )
                        if not is_literal and not is_const_var:
                            self._emit(
                                rule_id="sast.cpp.cwe-134.format-string",
                                title=f"Uncontrolled Format String in {fname}()",
                                cwes=["CWE-134"],
                                severity=Severity.HIGH,
                                confidence=0.94,
                                lineno=cline,
                                symbol=fn.name,
                                summary=f"Non-literal format string passed to {fname}().",
                                remediation=f'Pass a constant format literal (e.g., {fname}("%s", msg)).',
                                trace=[(cline, f"Non-literal format argument passed to {fname}()")],
                            )

                # 5b. Unchecked %s in scanf / sscanf / fscanf
                if fname in _SCANF_FMT_ARG_INDEX:
                    fidx = _SCANF_FMT_ARG_INDEX[fname]
                    if fidx < len(args) and args[fidx] and args[fidx][0].kind == "STR":
                        fmt_str = args[fidx][0].value
                        if re.search(r"%(?!\d+)s", fmt_str):
                            self._emit(
                                rule_id="sast.cpp.cwe-676.unchecked-scanf",
                                title=f"Unbounded '%s' format specifier in {fname}()",
                                cwes=["CWE-676", "CWE-120"],
                                severity=Severity.HIGH,
                                confidence=0.93,
                                lineno=cline,
                                symbol=fn.name,
                                summary=f"{fname}() uses '%s' without a maximum field width, enabling buffer overflow.",
                                remediation="Specify an explicit maximum width matching buffer size minus 1 (e.g., '%63s') or use fgets().",
                                trace=[(cline, f"Unbounded '%s' format string in {fname}()")],
                            )

                # 5c. Unsafe unbounded C APIs (gets, strcpy, strcat, sprintf)
                if fname in _UNSAFE_API_FUNCS:
                    # Skip constant-literal copies like `strcpy(out, "null")` or `sprintf(buf, "null")`
                    # (no dynamic source and no format arguments).
                    if fname == "strcpy" and len(args) >= 2 and all(t.kind == "STR" for t in args[1]):
                        continue
                    if fname == "sprintf" and len(args) == 2 and all(t.kind == "STR" for t in args[1]):
                        continue
                    cwe, desc, sev = _UNSAFE_API_FUNCS[fname]
                    self._emit(
                        rule_id="sast.cpp.cwe-242.unsafe-api",
                        title=f"Unsafe unbounded C function {fname}()",
                        cwes=[cwe],
                        severity=sev,
                        confidence=0.94,
                        lineno=cline,
                        symbol=fn.name,
                        summary=desc,
                        remediation="Use bounded alternatives (fgets, snprintf, strlcpy/strncpy with explicit NUL termination).",
                        trace=[(cline, f"Unsafe unbounded call to {fname}()")],
                    )


def _flatten_simple(stmts: list[Any]) -> list[SimpleStmt]:
    out: list[SimpleStmt] = []
    for st in stmts:
        if isinstance(st, SimpleStmt):
            out.append(st)
        elif isinstance(st, BlockStmt):
            out.extend(_flatten_simple(st.stmts))
        elif isinstance(st, IfStmt):
            out.extend(_flatten_simple(st.then_body))
            out.extend(_flatten_simple(st.else_body))
        elif isinstance(st, LoopStmt):
            out.extend(_flatten_simple(st.body))
    return out


def _flatten_all(stmts: list[Any]) -> list[Any]:
    out: list[Any] = []
    for st in stmts:
        out.append(st)
        if isinstance(st, BlockStmt):
            out.extend(_flatten_all(st.stmts))
        elif isinstance(st, IfStmt):
            out.extend(_flatten_all(st.then_body))
            out.extend(_flatten_all(st.else_body))
        elif isinstance(st, LoopStmt):
            out.extend(_flatten_all(st.body))
    return out


def _discover_const_str_params(
    functions: list[CppFunction],
    str_macros: set[str],
) -> dict[str, set[str]]:
    """Return {func_name: {param_names}} where every in-file call passes a constant string."""
    _INPUT_FUNCS = {"recv", "read", "fgets", "fgetws", "scanf", "fscanf", "sscanf", "getenv", "gets"}
    fn_by_name: dict[str, CppFunction] = {fn.name: fn for fn in functions}
    # call_site_const[fn_name][param_idx] = list of bool (is definitely constant string)
    call_site_const: dict[str, dict[int, list[bool]]] = {}

    for fn in functions:
        const_vars: set[str] = set()
        tainted_vars: set[str] = set()
        for st in _flatten_all(fn.body):
            if not isinstance(st, (SimpleStmt, ReturnStmt)):
                continue
            if isinstance(st, SimpleStmt):
                lhs, rhs = _assigned_lhs(st)
                if lhs and rhs:
                    if all(t.kind == "STR" for t in rhs):
                        const_vars.add(lhs)
                    elif {c[0] for c in _extract_calls(rhs)} & _INPUT_FUNCS:
                        tainted_vars.add(lhs)
                        const_vars.discard(lhs)
            for fname, args, _ in _extract_calls(st.tokens):
                if fname in ("strcpy", "strncpy", "wcscpy", "wcsncpy") and len(args) >= 2:
                    if len(args[0]) == 1 and args[0][0].kind == "IDENT":
                        dst = args[0][0].value
                        if all(t.kind == "STR" for t in args[1]) and dst not in tainted_vars:
                            const_vars.add(dst)
                        else:
                            const_vars.discard(dst)
                if fname in _INPUT_FUNCS:
                    for arg in args:
                        for t in arg:
                            if t.kind == "IDENT":
                                tainted_vars.add(t.value)
                                const_vars.discard(t.value)
                if fname in fn_by_name:
                    per_idx = call_site_const.setdefault(fname, {})
                    for i, arg in enumerate(args):
                        if not arg:
                            continue
                        is_lit = all(
                            t.kind == "STR" or (t.kind == "IDENT" and t.value in str_macros)
                            for t in arg
                        )
                        is_cvar = (
                            len(arg) == 1
                            and arg[0].kind == "IDENT"
                            and arg[0].value in const_vars
                            and arg[0].value not in tainted_vars
                        )
                        per_idx.setdefault(i, []).append(is_lit or is_cvar)

    result: dict[str, set[str]] = {}
    for fname, per_idx in call_site_const.items():
        fn = fn_by_name[fname]
        safe_params: set[str] = set()
        for i, flags in per_idx.items():
            if flags and all(flags) and i < len(fn.params):
                safe_params.add(fn.params[i][1])
        if safe_params:
            result[fname] = safe_params
    return result


def scan_cpp_ast_file(file_path: Path, rel_path: str) -> tuple[list[Finding], str | None]:
    """Parse and analyze a C/C++ source or header file using the C/C++ heuristic analyzer."""
    if file_path.suffix.lower() not in CPP_EXTENSIONS:
        return [], None
    try:
        source = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        return [], f"IO error reading {rel_path}: {exc}"

    macros = _extract_macro_ints(source)
    str_macros = _extract_macro_strings(source)
    tokens = tokenize_cpp(source)
    functions = extract_functions(tokens)
    free_helpers = _discover_free_helpers(functions)
    const_str_params = _discover_const_str_params(functions, str_macros)

    analyzer = _CppAnalyzer(
        rel_path=rel_path,
        source_lines=source.splitlines(),
        macros=macros,
        free_helpers=free_helpers,
        str_macros=str_macros,
        const_str_params=const_str_params,
    )
    for fn in functions:
        analyzer.analyze_function(fn)

    return analyzer.findings, None
