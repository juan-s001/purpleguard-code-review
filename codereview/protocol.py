"""7-stage review protocol runner (Design: protocol/pipeline.md).

Stages: 1 Intake, 2 Intent & triage, 3 Gather context, 4 Dimension
passes, 5 Verify (gate), 6 Consolidate, 7 Verdict & report.
Max 2 context loops in stage 5, then downgrade to a question.
Incremental re-review re-enters at stage 2 with only the new delta.
Fail closed to INCONCLUSIVE if config is unreadable.
"""
from __future__ import annotations

import fnmatch
import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

from .config import ConfigError, ReviewConfig, is_excluded, load_review_config
from .findings import Finding, consolidate
from .security import detect_injection, make_injection_finding, redact_secrets
from .verdict import compute_verdict

MAX_CONTEXT_LOOPS = 2

# Bundle root (the directory holding protocol/escalation.yaml).
_PKG_BUNDLE_ROOT = Path(__file__).resolve().parent / "_bundle"
_REPO_BUNDLE_ROOT = Path(__file__).resolve().parent.parent
BUNDLE_ROOT = _PKG_BUNDLE_ROOT if (_PKG_BUNDLE_ROOT / "protocol").is_dir() else _REPO_BUNDLE_ROOT
ESCALATION_YAML = BUNDLE_ROOT / "protocol" / "escalation.yaml"

# Fallback areas, mirroring protocol/escalation.yaml. Used only when the
# yaml cannot be read, so an escalation scan still runs instead of
# silently returning "nothing touched". The yaml is authoritative;
# keep this list in sync with it.
DEFAULT_ESCALATION_AREAS: list[dict] = [
    {"name": "authentication", "paths": ["**/auth/**", "**/login*", "**/session*", "**/oauth*", "**/*auth*"]},
    {"name": "authorization", "paths": ["**/authz/**", "**/permissions/**", "**/rbac/**", "**/*permission*"]},
    {"name": "cryptography", "paths": ["**/crypto/**", "**/*crypto*", "**/*encrypt*", "**/*sign*"]},
    {"name": "payments", "paths": ["**/billing/**", "**/payments/**", "**/webhooks/stripe*", "**/*stripe*", "**/*payment*"]},
    {"name": "data migrations", "paths": ["**/migrations/**", "**/migrate/**", "**/*.sql"]},
    {"name": "new dependencies", "paths": ["**/requirements*.txt", "**/pyproject.toml", "**/package.json", "**/go.mod", "**/Cargo.toml", "**/Gemfile"]},
    {"name": "infrastructure permissions", "paths": ["**/*.tf", "**/terraform/**", "**/*.yaml", "**/k8s/**", "**/iam/**"]},
    {"name": "concurrency primitives", "paths": ["**/*lock*", "**/*mutex*", "**/*thread*", "**/*queue*"]},
]


def _parse_escalation_yaml(text: str) -> list[dict]:
    """Minimal parser for protocol/escalation.yaml's subset: areas with
    ``- name: <area>`` and a flow-list ``paths: [...]``, plus
    ``extra_paths: [...]``. Returns [{name, paths}]."""
    areas: list[dict] = []
    current: dict | None = None
    for line in text.splitlines():
        stripped = line.strip()
        name_m = re.match(r"^-\s+name:\s*(.+?)\s*$", stripped)
        if name_m:
            current = {"name": name_m.group(1).strip("\"'"), "paths": []}
            areas.append(current)
            continue
        paths_m = re.match(r"^paths:\s*\[(.*)\]\s*$", stripped)
        if paths_m and current is not None:
            current["paths"] = re.findall(r'"([^"]*)"', paths_m.group(1))
            continue
        extra_m = re.match(r"^extra_paths:\s*\[(.*)\]\s*$", stripped)
        if extra_m:
            areas.append({"name": "__extra__", "paths": re.findall(r'"([^"]*)"', extra_m.group(1))})
    return [a for a in areas if a["paths"] or a["name"] != "__extra__"]


def load_escalation_areas(bundle_root: str | Path | None = None) -> list[dict]:
    """Load FR-11 escalation areas from protocol/escalation.yaml.

    Falls back to DEFAULT_ESCALATION_AREAS (same content) when the
    file is missing or unparsable, so the scan degrades to the
    built-in list rather than silently reporting nothing touched.
    """
    root = Path(bundle_root) if bundle_root else BUNDLE_ROOT
    yaml_path = root / "protocol" / "escalation.yaml"
    try:
        return _parse_escalation_yaml(yaml_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        return [dict(a, paths=list(a["paths"])) for a in DEFAULT_ESCALATION_AREAS]


def _extra_matches(pattern: str, path: str) -> bool:
    """Match one config ``escalate.add`` entry against a path.

    Entries with glob characters are glob-matched (same semantics as
    path exclusions); plain entries are substring matches, matching
    the MCP adapter's handling of ``escalate.add``.
    """
    if any(c in pattern for c in "*?["):
        return is_excluded(path, [pattern])
    return pattern in path


_CORE_WORD = re.compile(r"[A-Za-z]{3,}")


def _escalation_match(pattern: str, path: str) -> bool:
    """Match one escalation-area glob against a path, with a word-start
    guard on the pattern's literal cores.

    Plain fnmatch is substring-hungry: ``**/*lock*`` matches
    ``demo_block_injection.py`` ("b**lock**") and ``**/*sign*``
    matches ``design.py`` — ordinary words that merely contain the
    core. A core therefore only counts when it starts at a word
    boundary in the path (start of string, or preceded by a
    non-letter): ``my_lock.py`` and ``locks.py`` still match,
    ``block``/``clock``/``design``/``assign``/``mysql`` do not.

    Residual known noise: a word that *starts* with a core still
    matches, so ``author.py`` still touches ``**/*auth*`` (the core
    "auth" is at a word start). That is rarer than the block/design
    class and is documented, not silently fixed by over-fitting.
    """
    if not is_excluded(path, [pattern]):
        return False
    for core in _CORE_WORD.findall(pattern):
        if not re.search(r"(?<![A-Za-z])" + re.escape(core), path):
            return False
    return True


def scan_escalation(
    paths: list[str],
    *,
    areas: list[dict] | None = None,
    extra_paths: list[str] | None = None,
) -> list[str]:
    """Match changed-file paths against the FR-11 escalation areas.

    Returns the sorted, deduplicated names of the areas touched
    (e.g. ["authentication", "payments"]); [] when none match.
    ``extra_paths`` (config ``escalate.add``) are reported under the
    area name "configured escalation path".
    """
    areas = areas if areas is not None else load_escalation_areas()
    touched: set[str] = set()
    extras = list(extra_paths or [])
    for area in areas:
        if area["name"] == "__extra__":
            extras.extend(area["paths"])  # yaml extra_paths: same treatment
            continue
    for path in paths:
        for area in areas:
            if area["name"] == "__extra__":
                continue
            if any(_escalation_match(p, path) for p in area["paths"]):
                touched.add(area["name"])
        for extra in extras:
            if extra and _extra_matches(str(extra), path):
                touched.add("configured escalation path")
    return sorted(touched)

# Context priority (Design): 1 changed hunks+enclosing functions,
# 2 callers/callees, 3 tests, 4 types/interfaces/config, 5 docs/ADRs/issue,
# 6 project standards.
CONTEXT_PRIORITY = [
    "changed hunks with full enclosing functions/classes",
    "callers and callees of changed symbols",
    "tests covering the changed code (and missing ones)",
    "types, interfaces and configuration the change depends on",
    "documentation, ADRs and the linked issue",
    "project standards: contribution guide, style guide, code owners",
]

DIMENSION_GROUPS = {
    "a": ["D1", "D10", "D7"],   # correctness, concurrency, reliability
    "b": ["D5"],                # security
    "c": ["D2", "D3", "D6"],    # design, complexity, performance
    "d": ["D4", "D9", "D11", "D12", "D13", "D14", "D8"],  # tests, compat, docs, style, a11y, deps, observability
}

_FUNCTION_START = re.compile(
    r"^\s*(?:def |class |func |function |export\s+(?:async\s+)?function\s|"
    r"(?:public|private|protected)\s+\w[\w<>\[\]]*\s+\w+\s*\(|fn\s+\w+)"
)


@dataclass
class Chunk:
    id: str
    files: list[dict]  # [{file, start, end}]
    lines: int
    split_recommended: bool = False
    reason: str = ""


@dataclass
class RunLog:
    """What was read, tools run, skipped+why. Hashes, not code, unless enabled."""
    entries: list[dict] = field(default_factory=list)

    def add(self, stage: str, action: str, detail: str = "") -> None:
        self.entries.append({"stage": stage, "action": action, "detail": detail})

    def to_list(self) -> list[dict]:
        return list(self.entries)


def chunk_files(files, max_lines: int = 400) -> list[Chunk]:
    """Split into chunks of <= max_lines, keeping functions whole.

    A chunk never splits a function across chunks when a boundary is
    visible; a single function longer than max_lines is split with a
    note. Returns chunks + a split recommendation for large changes.
    """
    chunks: list[Chunk] = []
    total_lines = sum(f.line_count for f in files)
    for f in files:
        lines = f.content.splitlines()
        if len(lines) <= max_lines:
            chunks.append(Chunk(
                id=f"chunk-{len(chunks) + 1}",
                files=[{"file": f.path, "start": 1, "end": max(1, len(lines))}],
                lines=len(lines),
            ))
            continue
        # Find function/class boundaries to cut at.
        boundaries = [i for i, line in enumerate(lines) if _FUNCTION_START.match(line)]
        boundaries = [b for b in boundaries if b > 0]
        start = 0
        while start < len(lines):
            end = min(start + max_lines, len(lines))
            if end < len(lines):
                # Prefer the last boundary at or before `end`.
                cut = max([b for b in boundaries if start < b <= end], default=None)
                if cut is not None:
                    end = cut
            chunks.append(Chunk(
                id=f"chunk-{len(chunks) + 1}",
                files=[{"file": f.path, "start": start + 1, "end": end}],
                lines=end - start,
                split_recommended=True,
                reason=f"{f.path} exceeds {max_lines} lines; split at function boundary",
            ))
            start = end
    split_recommended = total_lines > max_lines
    if split_recommended and chunks:
        for c in chunks:
            c.split_recommended = True
        if len(chunks) > 1:
            chunks[0].reason = (
                f"Change is {total_lines} lines in {len(chunks)} chunks; "
                "consider splitting into smaller, separately reviewable changes (P10/FR-2)"
            )
    return chunks


def filter_previous_findings(findings: list[Finding], previous_findings: list[Finding] | None,
                             log=None) -> list[Finding]:
    """FR-10 (shared by the CLI and protocol paths): never repeat a
    finding the previous run already marked resolved/overridden.

    Matching is by stable fingerprint, so line shifts do not resurrect
    a resolved finding. Findings with no previous match, or a previous
    match still open, are kept.
    """
    if not previous_findings:
        return list(findings)
    prev_by_fp = {f.fingerprint: f for f in previous_findings}
    kept: list[Finding] = []
    for f in findings:
        prev = prev_by_fp.get(f.fingerprint)
        if prev and prev.status in ("resolved", "overridden"):
            if log is not None:
                entry = {"stage": "5-verify",
                         "action": "skipped previously resolved/overridden finding",
                         "detail": f.id}
                if hasattr(log, "add"):
                    log.add(entry["stage"], entry["action"], entry["detail"])
                else:
                    log.append(entry)
            continue
        kept.append(f)
    return kept


def context_coverage(context: dict) -> float:
    """Fraction of applicable context-priority items gathered.

    An item counts as applicable only when there was specific context
    to fetch (changed symbols for callers/callees/tests, imports for
    types/config, a linked doc for docs). Items with nothing to fetch
    are not applicable and do not penalise coverage; items whose
    context exists but could not be fetched are gaps and do.
    """
    gathered = len(context.get("gathered", []))
    gaps = len(context.get("gaps", []))
    total = gathered + gaps
    return gathered / total if total else 1.0


def coverage_for(context: dict, hard_shortfalls: int = 0) -> float:
    """Shared coverage for both review paths (standard/verdict.md).

    Context coverage, less 0.1 per hard shortfall (an excluded file, a
    failed chunk, truncated input) — context gaps are already priced
    into ``context_coverage`` and are not double-counted here.
    """
    return max(0.0, context_coverage(context) - 0.1 * hard_shortfalls)


# --- FR-3: local context gathering -------------------------------------

_SYMBOL_PATTERNS = [
    re.compile(r"^\s*(?:def|class)\s+([A-Za-z_][A-Za-z0-9_]*)"),          # Python
    re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)"),  # JS/TS
    re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)"),  # Go
    re.compile(r"^\s*(?:pub\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)"),          # Rust
    re.compile(r"^\s*(?:public|private|protected)\s+(?:static\s+)?[\w<>\[\]]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),  # Java/C#
    re.compile(r"^\s*def\s+(?:self\.)?([A-Za-z_][A-Za-z0-9_]*)"),         # Ruby
]

_IMPORT_PATTERNS = [
    re.compile(r"^\s*(?:import|from)\s+(\.+)?([A-Za-z_][A-Za-z0-9_\.]*)"),  # Python
    re.compile(r"""^\s*import\s+.*?\s+from\s+['"]([^'"]+)['"]"""),          # JS/TS
    re.compile(r"""require\(\s*['"]([^'"]+)['"]\s*\)"""),                   # JS/TS
    re.compile(r'^\s*import\s+"([^"]+)"'),                                   # Go
    re.compile(r"^\s*use\s+([A-Za-z_][A-Za-z0-9_:]*)"),                      # Rust
    re.compile(r"^\s*import\s+([A-Za-z_][A-Za-z0-9_\.]*)"),                  # Java/C#
]

_TEST_NAME = re.compile(r"(^|[/_.-])(test_|_test\.|test\.|\.test\.|spec\.)", re.IGNORECASE)
_MAX_SCOPE_FILES = 300
_MAX_SCOPE_BYTES = 200_000


def _defined_symbols(files) -> dict[str, list[str]]:
    """{file path: [symbol, ...]} defined in the changed files."""
    out: dict[str, list[str]] = {}
    for f in files:
        names: list[str] = []
        for line in f.content.splitlines():
            for pat in _SYMBOL_PATTERNS:
                m = pat.match(line)
                if m:
                    names.append(m.group(1))
                    break
        if names:
            out[f.path] = sorted(set(names))
    return out


def _local_scope(files, root: str | None) -> list[tuple[str, str]]:
    """Read-only search scope: the in-memory files plus, when ``root``
    is given, the repo tree under it (bounded, binaries skipped)."""
    import os
    scope: list[tuple[str, str]] = [(f.path, f.content) for f in files]
    if not root:
        return scope
    from .inputs import IGNORE_DIRS
    seen = {p for p, _ in scope}
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS and not d.startswith("."))
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            if path in seen or os.path.splitext(name)[1].lower() in {".pyc", ".png", ".jpg", ".pdf", ".zip"}:
                continue
            try:
                if os.path.getsize(path) > _MAX_SCOPE_BYTES:
                    continue
                with open(path, encoding="utf-8", errors="strict") as fh:
                    scope.append((path, fh.read()))
            except (OSError, UnicodeDecodeError):
                continue
            count += 1
            if count >= _MAX_SCOPE_FILES:
                return scope
    return scope


def _called_names_py(content: str) -> set[str] | None:
    """Bare ``Name(`` calls in a Python file, via tokenize.

    Returns None when the file does not tokenize (caller falls back
    to the regex scan). Tokenizing matters: the old regex scanned
    raw text, so prose in docstrings/comments — "Read the report
    (data/report.txt)", "a human has to approve it first" — counted
    as calls to ``report()`` / ``approve()`` and tanked coverage
    (dogfood Dec 4: 0.67 on a clean file, below the 0.7 minimum).
    Method calls (``obj.method(``) are excluded via the preceding
    ``.`` token.
    """
    import io
    import tokenize

    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(content).readline))
    except (tokenize.TokenError, SyntaxError, IndentationError):
        return None
    called: set[str] = set()
    for i, tok in enumerate(tokens):
        if tok.type != tokenize.NAME:
            continue
        if i + 1 >= len(tokens) or tokens[i + 1].string != "(":
            continue
        if i > 0 and tokens[i - 1].string == ".":
            continue
        called.add(tok.string)
    return called


_IMPORT_FROM = re.compile(r"^\s*from\s+[\w.]+\s+import\s+(.+)$")
_IMPORT_PLAIN = re.compile(r"^\s*import\s+(.+)$")


def _imported_names(content: str) -> set[str]:
    """Names bound by import statements (``from x import Y``,
    ``import x [as y]``) — callers of imported names are not
    unfetchable local callees, they are external."""
    names: set[str] = set()
    for line in content.splitlines():
        m = _IMPORT_FROM.match(line) or _IMPORT_PLAIN.match(line)
        if not m:
            continue
        for part in m.group(1).split(","):
            part = part.strip().strip("()")
            if not part or part == "*":
                continue
            if " as " in part:
                names.add(part.split(" as ")[-1].strip())
            else:
                names.add(part.split(".")[0].strip())
    return names


def _imports_of(files) -> list[tuple[str, bool]]:
    """(module, is_relative) imports in the changed files."""
    out: list[tuple[str, bool]] = []
    for f in files:
        for line in f.content.splitlines():
            stripped = line.strip()
            for pat in _IMPORT_PATTERNS:
                m = pat.search(line)
                if not m:
                    continue
                groups = [g for g in m.groups() if g]
                if not groups:
                    break
                module = groups[-1]
                is_relative = module.startswith(".") or stripped.startswith("from .")
                out.append((module.lstrip("."), is_relative))
                break
    return out


def _is_stdlib_or_external(module: str, local_stems: set[str]) -> bool:
    import sys
    top = module.split(".")[0].split("/")[0].split(":")[0]
    if top in getattr(sys, "stdlib_module_names", set()):
        return True
    if top in local_stems:
        return False
    # A bare top-level name with no local file of that name is an
    # external dependency (site-packages, npm, crates.io, ...), not
    # repo context that could have been fetched.
    return True


def gather_context(files, config: ReviewConfig | None = None, root: str | None = None,
                   description: str | None = None) -> dict:
    """Stage 3: context in priority order (FR-3); gaps are noted, not hidden.

    Fetches, read-only, callers/callees and tests for changed symbols
    from the in-memory files and — when ``root`` is given — the repo
    tree, plus local imports / config. Returns
    ``{"gathered", "gaps", "not_applicable", "coverage", "fetched"}``;
    ``coverage`` is the fraction of applicable priority items
    gathered (see ``context_coverage``). A gap names what could not be
    fetched and why; it never silently claims full coverage.
    """
    gathered: list[str] = []
    gaps: list[str] = []
    not_applicable: list[str] = []
    fetched: dict[str, list[str]] = {}
    scope = _local_scope(files, root)
    scope_by_path = {p: c for p, c in scope}
    symbols = _defined_symbols(files)
    all_symbols = sorted({s for names in symbols.values() for s in names})
    local_stems = {Path(p).stem for p, _ in scope}
    local_stems |= {Path(p).stem for p in scope_by_path}

    # 1. Changed hunks with full enclosing functions/classes — the input itself.
    gathered.append(f"1. {CONTEXT_PRIORITY[0]}: {sum(f.line_count for f in files)} lines in {len(files)} file(s)")

    # 2. Callers and callees of changed symbols.
    if not all_symbols:
        not_applicable.append(f"2. {CONTEXT_PRIORITY[1]}: no changed symbols (no functions/classes defined)")
    else:
        refs: dict[str, list[str]] = {}
        for symbol in all_symbols:
            hit_files = []
            for path, content in scope:
                if re.search(rf"\b{re.escape(symbol)}\b", content):
                    hit_files.append(path)
            refs[symbol] = sorted(set(hit_files))
        found = sorted({p for paths in refs.values() for p in paths})
        fetched["callers_callees"] = found
        missing_local = []
        for module, is_relative in _imports_of(files):
            if is_relative or not _is_stdlib_or_external(module, local_stems):
                top = module.split(".")[0]
                if top not in local_stems and not any(
                    Path(p).stem == top or Path(p).name == f"{top}.py" for p in scope_by_path
                ):
                    missing_local.append(module)
        if not root:
            # No repo to search: a bare call to a name defined nowhere
            # in the run is an unfetchable callee, recorded as a gap.
            # Calls are found with tokenize for Python (prose in
            # docstrings/comments must not count as calls — the old
            # raw-text regex flagged "report(" in "Read the report
            # (data/report.txt)"), with the regex as a fallback for
            # other languages. Imported names are defined, not missing.
            import builtins as _builtins_mod
            import keyword as _keyword_mod
            _BUILTINS = set(dir(_builtins_mod))
            defined = set(all_symbols) | _BUILTINS
            for f in files:
                defined |= _imported_names(f.content)
            called: set[str] = set()
            for f in files:
                names = None
                if f.path.endswith(".py") or f.language == "Python":
                    names = _called_names_py(f.content)
                if names is None:
                    names = set()
                    for m in re.finditer(r"(?<![\w.])([A-Za-z_][A-Za-z0-9_]*)\s*\(", f.content):
                        names.add(m.group(1))
                called |= names
            _KEYWORDS = set(_keyword_mod.kwlist)
            unresolved = sorted(c for c in called - defined if c not in _KEYWORDS)
            if unresolved:
                missing_local.extend(f"callee {c}()" for c in unresolved)
        if missing_local:
            gaps.append(
                f"2. {CONTEXT_PRIORITY[1]}: local module(s)/callee(s) referenced but not found locally: "
                + ", ".join(sorted(set(missing_local)))
                + (" — no repo root in this run" if not root else " — callers/callees defined there could not be fetched")
            )
        else:
            gathered.append(
                f"2. {CONTEXT_PRIORITY[1]}: searched {len(scope)} file(s); "
                + (f"references found in {', '.join(found)}" if found else "no callers/callees found in searched scope")
            )

    # 3. Tests covering the changed code (and missing ones).
    if not all_symbols:
        not_applicable.append(f"3. {CONTEXT_PRIORITY[2]}: no changed symbols to cover")
    else:
        changed_stems = {Path(f.path).stem for f in files}
        test_hits: list[str] = []
        for path, content in scope:
            base = Path(path).name
            if not _TEST_NAME.search(path) and "tests" not in path.split("/"):
                continue
            if any(re.search(rf"\b{re.escape(s)}\b", content) for s in all_symbols) \
                    or Path(path).stem.replace("test_", "").replace("_test", "") in changed_stems:
                test_hits.append(path)
        if test_hits:
            fetched["tests"] = sorted(set(test_hits))
            gathered.append(f"3. {CONTEXT_PRIORITY[2]}: fetched {', '.join(sorted(set(test_hits)))}")
        else:
            not_applicable.append(
                f"3. {CONTEXT_PRIORITY[2]}: no test files found locally for {', '.join(all_symbols)} "
                "(missing tests are a D4 finding, not a coverage failure)"
            )

    # 4. Types, interfaces and configuration the change depends on.
    imports = _imports_of(files)
    if not imports:
        not_applicable.append(f"4. {CONTEXT_PRIORITY[3]}: change has no imports / config references")
    else:
        missing = []
        found_mods: list[str] = []
        for module, is_relative in imports:
            top = module.split(".")[0]
            if not is_relative and _is_stdlib_or_external(module, local_stems):
                continue
            if top in local_stems:
                found_mods.append(module)
            else:
                missing.append(module)
        if missing:
            gaps.append(
                f"4. {CONTEXT_PRIORITY[3]}: local module(s) referenced but not found locally: "
                + ", ".join(sorted(set(missing)))
            )
        else:
            fetched["types_config"] = sorted(set(found_mods))
            gathered.append(
                f"4. {CONTEXT_PRIORITY[3]}: local imports resolved in scope"
                + (f" ({', '.join(sorted(set(found_mods)))})" if found_mods else " (stdlib/external only)")
            )

    # 5. Documentation, ADRs and the linked issue.
    intent_text = description or ""
    doc_ref = re.search(r"\b(ADR[-\s]?\d+|docs?/[^\s]+|#\d+|https?://\S+)", intent_text)
    docs_found: list[str] = []
    if root:
        from .inputs import IGNORE_DIRS  # noqa: F401  (kept for symmetry; walk below is bounded)
        import os
        for dirpath, dirnames, filenames in os.walk(str(root)):
            dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS and not d.startswith("."))
            for name in filenames:
                if name.endswith(".md") and ("docs" in dirpath or "adr" in dirpath.lower()):
                    docs_found.append(os.path.join(dirpath, name))
            if len(docs_found) >= 10:
                break
    if doc_ref:
        gaps.append(
            f"5. {CONTEXT_PRIORITY[4]}: linked reference {doc_ref.group(0)!r} "
            "cannot be fetched by the local runner (read-only local files only)"
        )
    elif docs_found:
        gathered.append(f"5. {CONTEXT_PRIORITY[4]}: {len(docs_found)} doc/ADR file(s) present under repo root")
    else:
        not_applicable.append(f"5. {CONTEXT_PRIORITY[4]}: no linked issue/doc referenced and no docs/adr found")

    # 6. Project standards.
    if config and config.project_standards:
        gathered.append(f"6. {CONTEXT_PRIORITY[5]}: {len(config.project_standards)} file(s) read")
    else:
        not_applicable.append(f"6. {CONTEXT_PRIORITY[5]}: no project standards found")
    context: dict[str, object] = {"gathered": gathered, "gaps": gaps, "not_applicable": not_applicable,
                                  "fetched": fetched}
    context["coverage"] = context_coverage(context)
    return context


def verify_findings(findings: list[Finding], files, max_loops: int = MAX_CONTEXT_LOOPS) -> tuple[list[Finding], list[str]]:
    """Stage 5 (gate, FR-7) — shared by the CLI and protocol paths.

    - Evidence found verbatim (whitespace-normalized) in the cited
      file, and every cited line that can be checked exists -> verified=True, kept.
    - Evidence not found after up to ``max_loops`` context loops, or a
      cited line past end-of-file -> downgraded to a Question
      (severity Question, label question).
    - Empty evidence -> dropped.
    Returns (kept_findings, notes).
    """
    by_path = {f.path: f.content for f in files}
    line_counts = {f.path: f.line_count for f in files}
    # Models often cite a bare basename ("app.py") for an input file
    # loaded as "src/app.py": resolve those too.
    for f in files:
        base = f.path.replace("\\", "/").rsplit("/", 1)[-1]
        by_path.setdefault(base, f.content)
        line_counts.setdefault(base, f.line_count)
    notes: list[str] = []
    kept: list[Finding] = []
    for f in findings:
        if not (f.evidence or "").strip():
            notes.append(f"{f.id}: dropped — no evidence")
            continue
        norm_ev = re.sub(r"\s+", " ", f.evidence.strip())
        found = False
        for loc in f.location:
            content = by_path.get(loc.get("file", ""), "")
            if not content:
                # Location file not in this run's input: cannot verify.
                continue
            norm_code = re.sub(r"\s+", " ", content)
            if norm_ev in norm_code:
                found = True
                break
        # FR-7: a cited line that does not exist is not verifiable,
        # even if the evidence text happens to appear elsewhere. A
        # finding with at least one valid cited line passes this check.
        any_valid_line = False
        any_checkable = False
        for loc in f.location:
            start = loc.get("start")
            limit = line_counts.get(loc.get("file", ""))
            if start is not None and limit is not None:
                any_checkable = True
                if 1 <= start <= limit:
                    any_valid_line = True
        if found and any_checkable and not any_valid_line:
            found = False
            notes.append(f"{f.id}: cited line does not exist in the file — downgraded to Question")
        if found:
            f.verified = True
            kept.append(f)
        else:
            # Context loops would re-gather here in a T1/T2 harness; in
            # this local runner there is no extra context to fetch, so
            # the finding is downgraded after the allowed loops. (The
            # old code ran a while loop that only incremented a counter;
            # loops = max_loops states the same outcome directly.)
            loops = max_loops
            if not any(n.startswith(f"{f.id}: cited line") for n in notes):
                notes.append(f"{f.id}: evidence not found in code after {loops} context loop(s) — downgraded to Question")
            f.verified = False
            f.severity = "Question"
            f.label = "question"
            f.decoration = ["non-blocking"]
            kept.append(f)
    return kept, notes


def build_report(
    *,
    findings: list[Finding],
    intent: dict,
    verdict: str,
    trace: list[str],
    dimension_status: dict,
    not_reviewed: list[str],
    versions: dict,
    config_hash: str,
    usage: dict | None = None,
    run_log: list[dict] | None = None,
    escalation_touched: bool = False,
) -> dict:
    """Assemble the canonical report dict (schemas/report.schema.json)."""
    return {
        "intent": intent,
        "verdict": {"verdict": verdict, "trace": trace, "escalation_touched": escalation_touched},
        "findings": [f.to_dict() for f in findings],
        "dimension_status": dimension_status,
        "not_reviewed": list(not_reviewed),
        "versions": dict(versions),
        "config_hash": config_hash,
        "usage": usage or {},
        "run_log": run_log or [],
    }


def dimension_status_for(findings: list[Finding]) -> dict:
    """Status for all D1-D14: reviewed when a finding covers it,
    otherwise not_applicable with a reason."""
    covered = {f.dimension for f in findings}
    out = {}
    for i in range(1, 15):
        dim = f"D{i}"
        if dim in covered:
            out[dim] = {"status": "reviewed", "reason": "finding(s) in this dimension"}
        else:
            out[dim] = {"status": "not_applicable", "reason": "no findings in this dimension in this change"}
    return out


def run_review(
    files,
    provider,
    *,
    config: ReviewConfig | None = None,
    repo_root: str | None = None,
    description: str | None = None,
    intent: str | None = None,
    previous_findings: list[Finding] | None = None,
    signals: dict | None = None,
    model: str = "",
    provider_name: str = "",
) -> dict:
    """Run stages 1-7 for ``files`` via ``provider``. Returns a report dict.

    Fail closed: unreadable config -> INCONCLUSIVE report, never APPROVE.
    """
    log = RunLog()
    versions: dict[str, object] = {"codereview": "1.0.0", "standard": "1.0.0"}
    if model:
        versions["model"] = model
    # Stage 1 — Intake
    try:
        cfg = config or load_review_config(repo_root=repo_root)
    except ConfigError as exc:
        log.add("1-intake", "config error (fail closed)", str(exc))
        return build_report(
            findings=[], intent={"summary": intent or description or "", "missing": not bool(description or intent)},
            verdict="INCONCLUSIVE", trace=[f"rule 2: configuration unreadable — {exc}"],
            dimension_status=dimension_status_for([]),
            not_reviewed=["all files: configuration unreadable"],
            versions=versions, config_hash="", run_log=log.to_list(),
        )
    log.add("1-intake", "config loaded", f"sources={cfg.sources or ['builtin']}")
    excluded, kept_files = [], []
    for f in files:
        if is_excluded(f.path, cfg.excludes):
            excluded.append(f"{f.path}: excluded by path rule (never sent to model)")
        else:
            kept_files.append(f)
    log.add("1-intake", "path exclusions applied", f"excluded={len(excluded)}")
    # Stage 2 — Intent & triage
    chunks = chunk_files(kept_files, cfg.max_chunk_lines)
    log.add("2-intent", "chunk plan", f"{len(chunks)} chunk(s), {sum(f.line_count for f in kept_files)} lines")
    intent_summary = intent or description or ""
    intent_obj = {"summary": intent_summary, "missing": not bool(intent_summary)}
    not_reviewed = list(excluded)
    if intent_obj["missing"]:
        not_reviewed.append("intent: no description / linked issue supplied")
    # Injection scan on change content (never followed). Held aside
    # until after the FR-10 filter: a live injection in the current
    # change must be reported even if a previous run marked it resolved.
    all_findings: list[Finding] = []
    injection_finding: Finding | None = None
    combined_text = "\n".join(f.content for f in kept_files)
    if description:
        combined_text += "\n" + description
    hits = detect_injection(combined_text)
    if hits:
        injection_finding = make_injection_finding(kept_files[0].path if kept_files else "change", hits)
        log.add("2-intent", "injection detected", f"{len(hits)} pattern(s) — reported, not followed")
    # Stage 1b — packs (LP-5) and frameworks (LP-6), before the prompt.
    from .packs import (
        detect_frameworks,
        discover_packs,
        filter_framework_findings,
        pack_prompt_section,
        unmatched_language_notes,
    )
    pack_set = discover_packs(repo_root=repo_root, org_path=getattr(cfg, "org_packs_path", "") or None)
    versions["packs"] = pack_set.versions
    for warning in pack_set.warnings:
        log.add("1-intake", "pack layer warning", warning)
    matched_packs = pack_set.match_packs_for_files([f.path for f in kept_files])
    detected_frameworks = detect_frameworks(kept_files, root=repo_root, pack_set=pack_set)
    packs_section = pack_prompt_section(pack_set, matched_packs, detected_frameworks)
    log.add("1-intake", "packs loaded",
            f"layers={pack_set.layers_loaded or ['builtin']}; matched={matched_packs or ['core-only']}; "
            f"frameworks={detected_frameworks or ['none']}")
    for note in unmatched_language_notes(kept_files, pack_set):
        not_reviewed.append(note)
        log.add("1-intake", "unmatched language (LP-4)", note)
    # Stage 3 — Gather context (FR-3; read-only fetch of callers/callees/tests)
    context = gather_context(kept_files, cfg, repo_root, description=description or intent)
    for g in context["gaps"]:
        not_reviewed.append(g)
    log.add("3-gather", "context gathered",
            f"{len(context['gathered'])} priority item(s) gathered, "
            f"{len(context['gaps'])} gap(s), coverage={context['coverage']:.2f}")
    # Stage 4 — Dimension passes (via the Reviewer, one call per chunk set)
    from .reviewer import Reviewer, parse_model_output

    reviewer = Reviewer(provider)
    failed_chunks = 0
    for chunk in chunks:
        chunk_files_list = []
        for entry in chunk.files:
            for f in kept_files:
                if f.path == entry["file"]:
                    from .inputs import CodeFile
                    seg = "\n".join(f.content.splitlines()[entry["start"] - 1: entry["end"]])
                    chunk_files_list.append(CodeFile(path=f.path, language=f.language, content=seg))
        if not chunk_files_list:
            continue
        try:
            system, prompt = reviewer.build_prompt_only(chunk_files_list, packs_section=packs_section)
            raw = provider.complete(prompt, system=system, max_tokens=8192)
            parsed = parse_model_output(raw, model=model, provider=provider_name)
            all_findings.extend(parsed.contract_findings)
            log.add("4-dimensions", f"chunk {chunk.id} reviewed", f"{len(parsed.contract_findings)} candidate finding(s)")
        except Exception as exc:  # provider failure: degrade, don't lose the run
            failed_chunks += 1
            log.add("4-dimensions", f"chunk {chunk.id} failed", str(exc)[:200])
            not_reviewed.append(f"{chunk.id}: provider error — {exc}"[:200])
    # Stage 5 — Verify (gate, FR-7; shared with the CLI path).
    verified, verify_notes = verify_findings(all_findings, kept_files)
    for note in verify_notes:
        log.add("5-verify", "verification", note)
    # System findings (injection, FR-1 intent) are appended after the
    # gate and after the FR-10 filter: they are produced by the
    # runner, not the model, and the filter must never hide a live
    # injection that is still in the change.
    if injection_finding is not None:
        verified.append(injection_finding)
    if intent_obj["missing"]:
        from .findings import make_finding
        verified.append(make_finding(
            label="question", decoration=["non-blocking"], severity="Question",
            dimension="D11", location=[{"file": kept_files[0].path if kept_files else "", "start": None, "end": None, "commit": None}],
            evidence=intent_summary or "(no description supplied)",
            explanation="No description, linked issue or commit message states the intent of this change (FR-1). Review proceeded on the assumption the code is as written.",
            suggestion="Add a description stating what and why this change exists.",
            confidence="high", rule="core.intent.missing", verified=True,
        ))
    # Incremental re-review (FR-10): never repeat resolved findings.
    verified = filter_previous_findings(verified, previous_findings, log)
    # Framework scoping (LP-6): drop findings for undetected frameworks.
    verified, framework_notes = filter_framework_findings(verified, detected_frameworks, pack_set)
    for note in framework_notes:
        log.add("5-verify", "framework filter (LP-6)", note)
    # Stage 6 — Consolidate
    consolidated, nits_dropped = consolidate(verified, cfg.max_nits)
    if nits_dropped:
        log.add("6-consolidate", "nit cap applied", f"dropped {nits_dropped} nit(s) over cap {cfg.max_nits}")
    if signals:
        from .signals import filter_linter_duplicates
        consolidated, dropped = filter_linter_duplicates(consolidated, signals)
        if dropped:
            log.add("6-consolidate", "linter duplicates removed", f"dropped {dropped}")
    # Stage 7 — Verdict & report. Coverage is the shared
    # context-coverage helper (standard/verdict.md): rule 2
    # (INCONCLUSIVE) governs over rule 3 (NEEDS_HUMAN) when coverage
    # is below the profile minimum, in both review paths.
    hard_shortfalls = len(excluded) + failed_chunks
    coverage = coverage_for(context, hard_shortfalls)
    # FR-11: scan changed paths against protocol/escalation.yaml
    # (+ config escalate.add). A touched area with no blocking
    # findings yields NEEDS_HUMAN via compute_verdict rule 3.
    touched_areas = scan_escalation(
        [f.path for f in kept_files], extra_paths=cfg.escalate_add)
    escalation_touched = bool(touched_areas)
    if touched_areas:
        log.add("2-intent", "escalation area(s) touched", ", ".join(touched_areas))
    verdict, trace = compute_verdict(consolidated, profile=cfg.strictness,
                                     coverage=coverage, escalation_touched=escalation_touched)
    content_hash = hashlib.sha256(combined_text.encode("utf-8")).hexdigest()[:12]
    return build_report(
        findings=consolidated, intent=intent_obj, verdict=verdict, trace=trace,
        dimension_status=dimension_status_for(consolidated),
        not_reviewed=not_reviewed, versions=versions, config_hash=cfg.config_hash,
        usage={"chunks": len(chunks), "content_hash": content_hash},
        run_log=log.to_list(), escalation_touched=escalation_touched,
    )
