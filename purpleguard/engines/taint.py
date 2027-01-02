"""Phase 1.5: Bounded inter-procedural taint analysis for Python AST."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field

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

_DEFAULT_SANITIZERS = {
    "os.path.basename",
    "basename",
    "shlex.quote",
    "quote",
    "html.escape",
    "escape",
    "markupsafe.escape",
    "int",
    "float",
    "bool",
    "urllib.parse.quote",
    "urllib.parse.quote_plus",
}

_SOURCE_ATTR_PREFIXES = (
    "request.args",
    "request.form",
    "request.values",
    "request.json",
    "request.data",
    "request.GET",
    "request.POST",
    "request.COOKIES",
    "request.headers",
    "request.query_params",
    "sys.argv",
)
_SOURCE_CALLS = {"input"}
_HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "options", "request"}

_SINK_META: dict[str, tuple[str, str, str, Severity, str]] = {
    "sqli": (
        "sast.taint.cwe-089.sql-injection",
        "Inter-procedural SQL Injection",
        "CWE-89",
        Severity.HIGH,
        "Use parameterized queries (bind variables) instead of passing tainted input into SQL strings.",
    ),
    "cmdi": (
        "sast.taint.cwe-078.command-injection",
        "Inter-procedural OS Command Injection",
        "CWE-78",
        Severity.CRITICAL,
        "Use subprocess.run() with an argument list and shell=False, or validate input against an allowlist.",
    ),
    "path-traversal": (
        "sast.taint.cwe-022.path-traversal",
        "Inter-procedural Path Traversal",
        "CWE-22",
        Severity.HIGH,
        "Sanitize filenames with os.path.basename() and verify the resolved path stays inside the base directory.",
    ),
    "code-injection": (
        "sast.taint.cwe-094.code-injection",
        "Inter-procedural Arbitrary Code Injection",
        "CWE-94",
        Severity.CRITICAL,
        "Never pass tainted user input to eval()/exec(); use ast.literal_eval() or an explicit parser.",
    ),
    "ssrf": (
        "sast.taint.cwe-918.ssrf",
        "Inter-procedural Server-Side Request Forgery (SSRF)",
        "CWE-918",
        Severity.HIGH,
        "Validate outbound URLs against an explicit host/scheme allowlist and block private/loopback IP ranges.",
    ),
    "xss": (
        "sast.taint.cwe-079.xss",
        "Inter-procedural Cross-Site Scripting (XSS)",
        "CWE-79",
        Severity.HIGH,
        "Escape untrusted values with html.escape() or auto-escaping templates instead of mark_safe/render_template_string.",
    ),
}


@dataclass(frozen=True)
class _SinkFlow:
    param_index: int
    sink_kind: str
    sink_name: str
    call_chain: tuple[str, ...]
    depth: int


@dataclass
class _FuncInfo:
    name: str
    rel_path: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    params: list[str]
    source_lines: list[str]
    imports: dict[str, str]
    return_taint_params: set[int] = field(default_factory=set)
    sink_flows: list[_SinkFlow] = field(default_factory=list)


def _attr_chain(node: ast.AST) -> str:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _resolve_name(node: ast.AST, imports: dict[str, str]) -> str:
    chain = _attr_chain(node)
    if not chain:
        return ""
    head, *rest = chain.split(".")
    resolved_head = imports.get(head, head)
    return ".".join([resolved_head, *rest])


def _extract_imports(tree: ast.AST) -> dict[str, str]:
    imports: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    imports[alias.asname] = alias.name
                else:
                    root_name = alias.name.split(".")[0]
                    imports[root_name] = root_name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                bound = alias.asname or alias.name
                imports[bound] = f"{mod}.{alias.name}" if mod else alias.name
    return imports


def _is_source_expr(node: ast.AST, imports: dict[str, str]) -> bool:
    if isinstance(node, ast.Call):
        resolved = _resolve_name(node.func, imports)
        if resolved in _SOURCE_CALLS:
            return True
        if any(resolved.startswith(p) for p in _SOURCE_ATTR_PREFIXES):
            return True
    if isinstance(node, ast.Subscript):
        base = _resolve_name(node.value, imports)
        if any(base.startswith(p) for p in _SOURCE_ATTR_PREFIXES):
            return True
    if isinstance(node, ast.Attribute):
        chain = _resolve_name(node, imports)
        if any(chain.startswith(p) for p in _SOURCE_ATTR_PREFIXES):
            return True
    return False


def _is_sanitizer_call(node: ast.AST, imports: dict[str, str], sanitizers: set[str]) -> bool:
    if not isinstance(node, ast.Call):
        return False
    resolved = _resolve_name(node.func, imports)
    attr_name = node.func.attr if isinstance(node.func, ast.Attribute) else ""
    return resolved in sanitizers or attr_name in sanitizers


def _expr_taint_labels(
    node: ast.AST,
    env: dict[str, set[int]],
    funcs: dict[str, _FuncInfo],
    imports: dict[str, str],
    sanitizers: set[str],
    *,
    source_label: int | None = None,
    caller_rel_path: str = "",
) -> set[int]:
    """Compute taint labels flowing out of an expression."""
    if _is_sanitizer_call(node, imports, sanitizers):
        return set()
    if source_label is not None and _is_source_expr(node, imports):
        return {source_label}
    if isinstance(node, ast.Name):
        return set(env.get(node.id, set()))
    if isinstance(node, ast.Constant):
        return set()
    if isinstance(node, ast.Call):
        callee_name = _attr_chain(node.func).split(".")[-1]
        callee = _resolve_callee(callee_name, caller_rel_path, funcs)
        if callee is not None:
            out: set[int] = set()
            for idx, arg in enumerate(node.args):
                if idx in callee.return_taint_params:
                    out |= _expr_taint_labels(
                        arg,
                        env,
                        funcs,
                        imports,
                        sanitizers,
                        source_label=source_label,
                        caller_rel_path=caller_rel_path,
                    )
            return out
        # For non-user functions (e.g., os.path.join, str.format), propagate taint from args
        out = set()
        if isinstance(node.func, ast.Attribute):
            out |= _expr_taint_labels(
                node.func.value,
                env,
                funcs,
                imports,
                sanitizers,
                source_label=source_label,
                caller_rel_path=caller_rel_path,
            )
        for arg in node.args:
            out |= _expr_taint_labels(
                arg,
                env,
                funcs,
                imports,
                sanitizers,
                source_label=source_label,
                caller_rel_path=caller_rel_path,
            )
        for kw in node.keywords:
            out |= _expr_taint_labels(
                kw.value,
                env,
                funcs,
                imports,
                sanitizers,
                source_label=source_label,
                caller_rel_path=caller_rel_path,
            )
        return out

    labels: set[int] = set()
    for child in ast.iter_child_nodes(node):
        labels |= _expr_taint_labels(
            child,
            env,
            funcs,
            imports,
            sanitizers,
            source_label=source_label,
            caller_rel_path=caller_rel_path,
        )
    return labels


def _direct_sink_kind(
    call: ast.Call,
    imports: dict[str, str],
    extra_sql_sinks: set[str],
) -> tuple[str, str, ast.AST] | None:
    """Return (sink_kind, sink_name, target_arg) if call is a security sink."""
    resolved = _resolve_name(call.func, imports)
    attr_name = call.func.attr if isinstance(call.func, ast.Attribute) else ""

    if (attr_name in ("execute", "executemany") or resolved in extra_sql_sinks) and call.args:
        # Static SQL literal with bind parameters is safe
        if not (isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str)):
            return ("sqli", resolved or attr_name, call.args[0])

    if resolved in ("os.system", "os.popen") and call.args:
        return ("cmdi", resolved, call.args[0])

    if resolved in (
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_output",
        "subprocess.check_call",
    ) and call.args:
        for kw in call.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                return ("cmdi", resolved, call.args[0])
        # Even with shell=False, a tainted command executable (argv[0]) enables command execution.
        if isinstance(call.args[0], (ast.List, ast.Tuple)) and call.args[0].elts:
            return ("cmdi", resolved, call.args[0].elts[0])

    if resolved == "open" and call.args:
        return ("path-traversal", "open", call.args[0])

    if resolved in ("eval", "exec") and call.args:
        return ("code-injection", resolved, call.args[0])

    if (
        (resolved.startswith(("requests.", "httpx.")) and attr_name in _HTTP_METHODS)
        or resolved == "urllib.request.urlopen"
    ) and call.args:
        return ("ssrf", resolved, call.args[0])

    if (
        resolved.endswith(".mark_safe")
        or resolved in ("mark_safe", "Markup", "markupsafe.Markup", "flask.render_template_string", "render_template_string")
        or attr_name in ("mark_safe", "render_template_string")
    ) and call.args:
        return ("xss", resolved or attr_name, call.args[0])

    return None


def _resolve_callee(
    callee_name: str,
    caller_rel_path: str,
    funcs: dict[str, _FuncInfo],
) -> _FuncInfo | None:
    """Resolve a callee preferring same-file definitions, then a unique cross-file match."""
    same_file_key = f"{caller_rel_path}::{callee_name}"
    if same_file_key in funcs:
        return funcs[same_file_key]
    matches = [info for info in funcs.values() if info.name == callee_name]
    return matches[0] if len(matches) == 1 else None


def _collect_taint_functions(
    parsed_modules: list[tuple[str, ast.AST, list[str]]],
) -> dict[str, _FuncInfo]:
    funcs: dict[str, _FuncInfo] = {}
    for rel_path, tree, lines in parsed_modules:
        imports = _extract_imports(tree)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                params = [arg.arg for arg in node.args.args if arg.arg != "self"]
                key = f"{rel_path}::{node.name}"
                funcs[key] = _FuncInfo(
                    name=node.name,
                    rel_path=rel_path,
                    node=node,
                    params=params,
                    source_lines=lines,
                    imports=imports,
                )
    return funcs


def _record_call_sink_flows(
    fn: _FuncInfo,
    stmt: ast.Call,
    env: dict[str, set[int]],
    funcs: dict[str, _FuncInfo],
    sanitizers: set[str],
    sql_sinks: set[str],
    seen_flows: set[tuple[int, str, tuple[str, ...]]],
    max_call_depth: int,
) -> bool:
    changed = False
    direct = _direct_sink_kind(stmt, fn.imports, sql_sinks)
    if direct is not None:
        sink_kind, sink_name, target_arg = direct
        for p_idx in _expr_taint_labels(
            target_arg, env, funcs, fn.imports, sanitizers, caller_rel_path=fn.rel_path
        ):
            key: tuple[int, str, tuple[str, ...]] = (p_idx, sink_kind, (fn.name, sink_name))
            if key not in seen_flows:
                seen_flows.add(key)
                fn.sink_flows.append(
                    _SinkFlow(
                        param_index=p_idx,
                        sink_kind=sink_kind,
                        sink_name=sink_name,
                        call_chain=(fn.name, sink_name),
                        depth=1,
                    )
                )
                changed = True

    callee_name = _attr_chain(stmt.func).split(".")[-1]
    callee = _resolve_callee(callee_name, fn.rel_path, funcs)
    if callee is not None and callee is not fn:
        for cflow in callee.sink_flows:
            if cflow.depth >= max_call_depth or cflow.param_index >= len(stmt.args):
                continue
            arg_labels = _expr_taint_labels(
                stmt.args[cflow.param_index],
                env,
                funcs,
                fn.imports,
                sanitizers,
                caller_rel_path=fn.rel_path,
            )
            for p_idx in arg_labels:
                chain = (fn.name, *cflow.call_chain)
                key = (p_idx, cflow.sink_kind, chain)
                if key not in seen_flows:
                    seen_flows.add(key)
                    fn.sink_flows.append(
                        _SinkFlow(
                            param_index=p_idx,
                            sink_kind=cflow.sink_kind,
                            sink_name=cflow.sink_name,
                            call_chain=chain,
                            depth=cflow.depth + 1,
                        )
                    )
                    changed = True
    return changed


def _propagate_taint_summaries(
    funcs: dict[str, _FuncInfo],
    sanitizers: set[str],
    sql_sinks: set[str],
    max_call_depth: int,
    max_nodes: int,
) -> None:
    nodes_visited = 0
    for _round in range(max_call_depth):
        changed = False
        for fn in funcs.values():
            env: dict[str, set[int]] = {p: {idx} for idx, p in enumerate(fn.params)}
            seen_flows: set[tuple[int, str, tuple[str, ...]]] = {
                (sf.param_index, sf.sink_kind, sf.call_chain) for sf in fn.sink_flows
            }
            for stmt in ast.walk(fn.node):
                nodes_visited += 1
                if nodes_visited > max_nodes:
                    break
                if isinstance(stmt, ast.Assign):
                    rhs_labels = _expr_taint_labels(
                        stmt.value, env, funcs, fn.imports, sanitizers, caller_rel_path=fn.rel_path
                    )
                    for target in stmt.targets:
                        if isinstance(target, ast.Name):
                            env[target.id] = rhs_labels
                elif isinstance(stmt, ast.Return) and stmt.value is not None:
                    ret_labels = _expr_taint_labels(
                        stmt.value, env, funcs, fn.imports, sanitizers, caller_rel_path=fn.rel_path
                    )
                    if not ret_labels.issubset(fn.return_taint_params):
                        fn.return_taint_params |= ret_labels
                        changed = True
                elif isinstance(stmt, ast.Call):
                    if _record_call_sink_flows(
                        fn, stmt, env, funcs, sanitizers, sql_sinks, seen_flows, max_call_depth
                    ):
                        changed = True
            if nodes_visited > max_nodes:
                break
        if not changed or nodes_visited > max_nodes:
            break


def _build_taint_finding(
    fn: _FuncInfo,
    cflow: _SinkFlow,
    stmt: ast.Call,
    lineno: int,
    funcs: dict[str, _FuncInfo],
) -> Finding:
    rule_id, title, cwe, severity, remediation = _SINK_META[cflow.sink_kind]
    full_chain = " -> ".join([fn.name, *cflow.call_chain])
    snippet = (
        fn.source_lines[lineno - 1].strip()
        if 1 <= lineno <= len(fn.source_lines)
        else ""
    )
    src_line = getattr(stmt, "lineno", lineno)
    flow_steps: list[FlowStep] = [
        FlowStep(
            path=fn.rel_path,
            line=src_line,
            message=f"Tainted input enters call chain in '{fn.name}'",
        )
    ]
    for hop in cflow.call_chain[:-1]:
        hop_fn = _resolve_callee(hop, fn.rel_path, funcs)
        hop_path = hop_fn.rel_path if hop_fn else fn.rel_path
        hop_line = getattr(hop_fn.node, "lineno", src_line) if hop_fn else src_line
        flow_steps.append(
            FlowStep(
                path=hop_path,
                line=hop_line,
                message=f"Taint propagates through '{hop}()'",
            )
        )
    if cflow.call_chain:
        sink_callee = _resolve_callee(cflow.call_chain[-1], fn.rel_path, funcs)
        sink_path = sink_callee.rel_path if sink_callee else fn.rel_path
        sink_line = getattr(sink_callee.node, "lineno", src_line) if sink_callee else src_line
        flow_steps.append(
            FlowStep(
                path=sink_path,
                line=sink_line,
                message=f"Taint reaches {cwe} sink '{cflow.sink_name}'",
            )
        )
    fp = compute_fingerprint(rule_id, fn.rel_path, f"{fn.name}|{full_chain}")
    return Finding(
        rule_id=rule_id,
        title=title,
        cwe=[cwe],
        engines=["sast"],
        severity=severity,
        confidence=0.91,
        location=Location(
            kind="source",
            path=fn.rel_path,
            start_line=lineno,
            end_line=getattr(stmt, "end_lineno", lineno),
            symbol=fn.name,
        ),
        evidence=[
            Evidence(
                engine="sast",
                summary=f"Cross-function taint flow (depth {cflow.depth}): {full_chain}",
                snippet=snippet,
                trace=build_trace(flow_steps),
            )
        ],
        remediation=Remediation(summary=remediation, rotate_first=False),
        fingerprint=fp,
    )


def _detect_cross_function_flows(
    funcs: dict[str, _FuncInfo],
    sanitizers: set[str],
    max_call_depth: int,
) -> list[Finding]:
    findings: list[Finding] = []
    emitted_keys: set[tuple[str, int, str]] = set()
    source_sentinel = -1

    for fn in funcs.values():
        env: dict[str, set[int]] = {}
        for stmt in ast.walk(fn.node):
            if isinstance(stmt, ast.Assign):
                rhs = _expr_taint_labels(
                    stmt.value,
                    env,
                    funcs,
                    fn.imports,
                    sanitizers,
                    source_label=source_sentinel,
                    caller_rel_path=fn.rel_path,
                )
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        env[target.id] = rhs
            elif isinstance(stmt, ast.Call):
                callee_name = _attr_chain(stmt.func).split(".")[-1]
                callee = _resolve_callee(callee_name, fn.rel_path, funcs)
                if callee is None or callee is fn:
                    continue
                for cflow in callee.sink_flows:
                    if cflow.depth > max_call_depth or cflow.param_index >= len(stmt.args):
                        continue
                    arg_labels = _expr_taint_labels(
                        stmt.args[cflow.param_index],
                        env,
                        funcs,
                        fn.imports,
                        sanitizers,
                        source_label=source_sentinel,
                        caller_rel_path=fn.rel_path,
                    )
                    if source_sentinel not in arg_labels:
                        continue
                    lineno = getattr(stmt, "lineno", 1)
                    dedupe_key = (fn.rel_path, lineno, cflow.sink_kind)
                    if dedupe_key in emitted_keys:
                        continue
                    emitted_keys.add(dedupe_key)
                    findings.append(_build_taint_finding(fn, cflow, stmt, lineno, funcs))
    return findings


def analyze_interprocedural_taint(
    parsed_modules: list[tuple[str, ast.AST, list[str]]],
    *,
    max_call_depth: int = 4,
    max_nodes: int = 5000,
    extra_sql_sinks: set[str] | None = None,
    extra_path_sanitizers: set[str] | None = None,
) -> list[Finding]:
    """Run bounded inter-procedural taint analysis across parsed Python modules."""
    sanitizers = set(_DEFAULT_SANITIZERS) | (extra_path_sanitizers or set())
    sql_sinks = set(extra_sql_sinks or set())
    funcs = _collect_taint_functions(parsed_modules)
    if not funcs:
        return []
    _propagate_taint_summaries(funcs, sanitizers, sql_sinks, max_call_depth, max_nodes)
    return _detect_cross_function_flows(funcs, sanitizers, max_call_depth)
