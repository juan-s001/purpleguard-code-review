"""Language-pack discovery and framework scoping (LP-4, LP-5, LP-6).

Pack layers, later extending earlier, never silently weakening:
  1. built-in — ``languages/`` in this bundle;
  2. organization — ``~/.config/codereview/packs/``, or the path in
     ``CODEREVIEW_ORG_PACKS`` / review config ``org_packs_path``;
  3. repository — ``<repo>/.codereview/packs/*/``.

A later layer may add rules and raise severities. It may lower a
severity only with a written ``justification:`` in the rule file, and
never for a security / data-loss rule (LP-2/LP-5): such a lowering is
rejected, logged in ``PackSet.warnings``, and the earlier severity
stands. Severity floors behave the same way (a later floor may only
raise).

Framework rules (LP-6) carry ``applies_to`` and apply only where that
framework is detected in the change (imports / manifests). Unknown
languages (LP-4) fall back to the core standard with a visible notice
naming the unmatched language; the review never fails for a missing pack.
"""
from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .findings import SEVERITY_RANK

_PKG_BUNDLE_ROOT = Path(__file__).resolve().parent / "_bundle"
_REPO_BUNDLE_ROOT = Path(__file__).resolve().parent.parent
BUNDLE_ROOT = _PKG_BUNDLE_ROOT if (_PKG_BUNDLE_ROOT / "languages").is_dir() else _REPO_BUNDLE_ROOT
BUILTIN_PACKS_DIR = BUNDLE_ROOT / "languages"
DEFAULT_ORG_PACKS_DIR = Path(os.path.expanduser("~/.config/codereview/packs"))
REPO_PACKS_DIRNAME = ".codereview"

# Extensions that are not code: never reported as "unmatched language".
NON_CODE_EXTS = {
    ".md", ".txt", ".rst", ".json", ".toml", ".lock", ".cfg", ".ini",
    ".csv", ".tsv", ".log", ".sum", ".mod",
}

# Import / content markers that prove a framework is in use. Only
# frameworks a loaded pack declares are detected; a framework with no
# marker here falls back to a plain name search in file contents and
# manifests.
FRAMEWORK_MARKERS: dict[str, list[str]] = {
    "django": [r"import django\b", r"from django\b", r"DJANGO_SETTINGS_MODULE"],
    "flask": [r"import flask\b", r"from flask\b"],
    "fastapi": [r"import fastapi\b", r"from fastapi\b"],
    "react": [r"from ['\"]react['\"]", r"import React\b", r"require\(['\"]react['\"]\)"],
    "express": [r"require\(['\"]express['\"]\)", r"from ['\"]express['\"]"],
    "nestjs": [r"@nestjs/", r"from ['\"]@nestjs"],
    "spring": [r"org\.springframework"],
    "spring-boot": [r"org\.springframework\.boot"],
    "gin": [r"github\.com/gin-gonic/gin"],
    "echo": [r"github\.com/labstack/echo"],
    "grpc": [r"google\.golang\.org/grpc", r"\bimport grpc\b"],
    "tokio": [r"\btokio::", r"use tokio\b"],
    "axum": [r"\baxum::", r"use axum\b"],
    "actix-web": [r"\bactix_web::", r"use actix_web\b"],
    "aspnet-core": [r"Microsoft\.AspNetCore"],
    "entity-framework": [r"Microsoft\.EntityFrameworkCore"],
    "rails": [r"Rails\.application", r"require ['\"]rails['\"]", r"< Rails::"],
    "sinatra": [r"require ['\"]sinatra['\"]"],
    "flyway": [r"org\.flywaydb", r"\bflyway\b"],
    "alembic": [r"from alembic\b", r"import alembic\b"],
    "rails-migrations": [r"ActiveRecord::Migration"],
    "terraform": [r"\bterraform\s*\{", r"\bresource\s+\""],
    "kubernetes": [r"kind:\s*(Deployment|Service|Pod|StatefulSet)"],
    "helm": [r"\{\{\s*\.Values\b"],
    "ktor": [r"io\.ktor"],
}

MANIFEST_NAMES = (
    "requirements.txt", "requirements*.txt", "pyproject.toml", "Pipfile",
    "package.json", "go.mod", "Cargo.toml", "Gemfile", "pom.xml",
    "build.gradle", "*.csproj", "composer.json",
)


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _parse_inline_list(value: str) -> list[str]:
    value = value.strip()
    if value in ("", "{}", "[]"):
        return []
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_unquote(p.strip()) for p in inner.split(",")]
    return [_unquote(value)]


def _parse_yaml_subset(path: str | Path) -> dict:
    """Minimal YAML reader for the flat shape pack.yaml / rule files use.

    Top-level ``key: value`` (scalar or inline list), one level of
    nested maps (``key:`` + indented ``sub: value``) and block lists
    (``key:`` + indented ``- item``). Raises ValueError on anything it
    cannot understand.
    """
    data: dict = {}
    current_key: str | None = None
    current_sub: dict | list | None = None
    with open(path, encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            indent = len(line) - len(line.lstrip())
            stripped = line.strip()
            if indent == 0:
                if ":" not in stripped:
                    raise ValueError(f"{path}:{lineno}: cannot parse {line!r}")
                key, _, value = stripped.partition(":")
                key, value = key.strip(), value.strip()
                current_key = key
                if value == "":
                    current_sub = {}
                    data[key] = current_sub
                elif value.startswith("[") or value == "{}":
                    data[key] = _parse_inline_list(value)
                    current_sub = None
                else:
                    data[key] = _unquote(value)
                    current_sub = None
            elif indent == 2 and current_key is not None:
                if current_sub is None:
                    current_sub = {}
                    data[current_key] = current_sub
                if stripped.startswith("- "):
                    if isinstance(current_sub, dict) and not current_sub:
                        lst: list = []
                        data[current_key] = lst
                        current_sub = lst
                    if not isinstance(current_sub, list):
                        raise ValueError(f"{path}:{lineno}: mixed map/list under {current_key}")
                    current_sub.append(_unquote(stripped[2:].strip()))
                elif ":" in stripped:
                    if not isinstance(current_sub, dict):
                        raise ValueError(f"{path}:{lineno}: list item in map under {current_key}")
                    key, _, value = stripped.partition(":")
                    key, value = key.strip(), value.strip()
                    if value == "":
                        current_sub[key] = {}
                    elif value.startswith("[") or value == "{}":
                        current_sub[key] = _parse_inline_list(value)
                    else:
                        current_sub[key] = _unquote(value)
                else:
                    raise ValueError(f"{path}:{lineno}: cannot parse {line!r}")
            else:
                raise ValueError(f"{path}:{lineno}: cannot parse {line!r}")
    return data


def _parse_rule_frontmatter(path: Path) -> dict:
    """Parse the ``---`` front-matter of a rule file. {} if absent."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return {}
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}
    body: list[str] = []
    for line in lines[1:]:
        if line.strip() == "---":
            break
        body.append(line)
    out: dict = {}
    for line in body:
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip(), value.strip()
        if value.startswith("["):
            out[key] = _parse_inline_list(value)
        else:
            out[key] = _unquote(value)
    return out


@dataclass
class RuleInfo:
    id: str
    severity: str
    dimension: str = ""
    applies_to: list[str] = field(default_factory=list)
    justification: str = ""
    layer: str = ""
    pack_id: str = ""

    @property
    def is_security(self) -> bool:
        lowered = self.id.lower()
        return ".security." in lowered or "data-loss" in lowered or "dataloss" in lowered


@dataclass
class Pack:
    id: str
    version: str
    layer: str
    root: Path
    rules: dict[str, RuleInfo] = field(default_factory=dict)
    frameworks: list[str] = field(default_factory=list)
    globs: list[str] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    severity_floor: dict[str, str] = field(default_factory=dict)


@dataclass
class PackSet:
    """Effective packs after merging builtin < org < repo."""
    packs: dict[str, Pack] = field(default_factory=dict)
    rules: dict[str, RuleInfo] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    layers_loaded: list[str] = field(default_factory=list)

    @property
    def versions(self) -> dict[str, str]:
        return {pid: p.version for pid, p in sorted(self.packs.items())}

    def match_packs_for_files(self, files: list[str]) -> list[str]:
        """Pack ids whose globs match any of the given file paths."""
        matched: set[str] = set()
        for path in files:
            base = path.rsplit("/", 1)[-1]
            for pid, pack in self.packs.items():
                if any(fnmatch.fnmatch(path, g) or fnmatch.fnmatch(base, g.replace("**/", ""))
                       for g in pack.globs):
                    matched.add(pid)
        return sorted(matched)


def _load_pack_dir(pack_dir: Path, layer: str) -> Pack | None:
    manifest = pack_dir / "pack.yaml"
    if not manifest.is_file():
        return None
    try:
        data = _parse_yaml_subset(manifest)
    except (ValueError, OSError):
        return None
    pack_id = str(data.get("id", "") or pack_dir.name)
    detect = data.get("detect") or {}
    rules_dir = pack_dir / "rules"
    rules: dict[str, RuleInfo] = {}
    for rule_id in data.get("rules") or []:
        rule_id = str(rule_id)
        fm = _parse_rule_frontmatter(rules_dir / f"{rule_id}.md")
        rules[rule_id] = RuleInfo(
            id=rule_id,
            severity=str(fm.get("default_severity", "") or "Minor"),
            dimension=str(fm.get("dimension", "") or ""),
            applies_to=list(fm.get("applies_to") or []),
            justification=str(fm.get("justification", "") or ""),
            layer=layer, pack_id=pack_id,
        )
    floor = data.get("severity_floor") or {}
    return Pack(
        id=pack_id, version=str(data.get("version", "0.0.0") or "0.0.0"),
        layer=layer, root=pack_dir, rules=rules,
        frameworks=[str(f) for f in (data.get("frameworks") or [])],
        globs=[str(g) for g in (detect.get("globs") or [])],
        manifests=[str(m) for m in (detect.get("manifests") or [])],
        severity_floor={str(k): str(v) for k, v in (floor or {}).items()},
    )


def _is_lower(new_sev: str, old_sev: str) -> bool:
    return SEVERITY_RANK.get(new_sev, 3) > SEVERITY_RANK.get(old_sev, 3)


def discover_packs(
    repo_root: str | Path | None = None,
    org_path: str | Path | None = None,
    builtin_root: str | Path | None = None,
) -> PackSet:
    """Load and merge pack layers: builtin < org < repo (LP-5).

    ``org_path`` is the config-declared org packs directory; when
    omitted, ``$CODEREVIEW_ORG_PACKS`` wins, then
    ``~/.config/codereview/packs``. A layer that fails to parse is
    skipped with a warning, never fatal: the core standard always applies.
    """
    out = PackSet()
    layers: list[tuple[str, Path | None]] = [("builtin", Path(builtin_root) if builtin_root else BUILTIN_PACKS_DIR)]
    org_dir: Path | None = None
    if org_path:
        org_dir = Path(org_path)
    elif os.environ.get("CODEREVIEW_ORG_PACKS"):
        org_dir = Path(os.environ["CODEREVIEW_ORG_PACKS"])
    elif DEFAULT_ORG_PACKS_DIR.is_dir():
        org_dir = DEFAULT_ORG_PACKS_DIR
    layers.append(("org", org_dir))
    repo_dir = Path(repo_root) / REPO_PACKS_DIRNAME / "packs" if repo_root else None
    layers.append(("repo", repo_dir))

    for layer, root in layers:
        if root is None or not root.is_dir():
            continue
        loaded_here = False
        for pack_dir in sorted(p for p in root.iterdir() if p.is_dir()):
            if pack_dir.name.startswith(("_", ".")):
                continue
            pack = _load_pack_dir(pack_dir, layer)
            if pack is None:
                out.warnings.append(f"{layer} pack {pack_dir.name}: pack.yaml unreadable — skipped")
                continue
            loaded_here = True
            existing = out.packs.get(pack.id)
            if existing is None:
                out.packs[pack.id] = pack
                out.rules.update(pack.rules)
                continue
            # Merge: later layer extends the earlier pack.
            for rule_id, rule in pack.rules.items():
                prev = out.rules.get(rule_id)
                if prev is None:
                    out.rules[rule_id] = rule
                    existing.rules[rule_id] = rule
                    continue
                if rule.severity == prev.severity:
                    out.rules[rule_id] = rule
                    existing.rules[rule_id] = rule
                    continue
                if _is_lower(rule.severity, prev.severity):
                    if rule.is_security or prev.is_security:
                        out.warnings.append(
                            f"{layer} pack {pack.id}: lowering {rule_id} "
                            f"{prev.severity} -> {rule.severity} rejected — "
                            "security / data-loss severities are never lowered (LP-2/LP-5)"
                        )
                        continue
                    if not rule.justification.strip():
                        out.warnings.append(
                            f"{layer} pack {pack.id}: lowering {rule_id} "
                            f"{prev.severity} -> {rule.severity} rejected — "
                            "lowering a severity needs a written justification (LP-2/LP-5)"
                        )
                        continue
                    out.warnings.append(
                        f"{layer} pack {pack.id}: lowering {rule_id} "
                        f"{prev.severity} -> {rule.severity} applied with justification: "
                        f"{rule.justification.strip()[:200]}"
                    )
                # Raise, or justified lowering: apply.
                out.rules[rule_id] = rule
                existing.rules[rule_id] = rule
            for rule_id, floor_sev in pack.severity_floor.items():
                prev_floor = existing.severity_floor.get(rule_id)
                if prev_floor and _is_lower(floor_sev, prev_floor):
                    out.warnings.append(
                        f"{layer} pack {pack.id}: lowering severity floor for {rule_id} "
                        f"{prev_floor} -> {floor_sev} rejected (LP-2/LP-5)"
                    )
                    continue
                existing.severity_floor[rule_id] = floor_sev
            existing.frameworks = sorted(set(existing.frameworks) | set(pack.frameworks))
            existing.globs = sorted(set(existing.globs) | set(pack.globs))
            if pack.version > existing.version:
                existing.version = pack.version
        if loaded_here:
            out.layers_loaded.append(layer)
    return out


def unmatched_languages(files, pack_set: PackSet | None = None) -> list[dict]:
    """Files no pack matches, grouped by extension (LP-4).

    Returns [{extension, language, files}] sorted by extension.
    Non-code extensions (.md, .json, ...) are not reported.
    ``files`` are CodeFile objects or plain paths.
    """
    pack_set = pack_set or discover_packs()
    grouped: dict[str, list[str]] = {}
    for f in files:
        path = f.path if hasattr(f, "path") else str(f)
        ext = os.path.splitext(path)[1].lower()
        if not ext or ext in NON_CODE_EXTS:
            continue
        if pack_set.match_packs_for_files([path]):
            continue
        grouped.setdefault(ext, []).append(path)
    from .inputs import EXT_TO_LANG
    return [
        {"extension": ext, "language": EXT_TO_LANG.get(ext, ext.lstrip(".") or "unknown"),
         "files": sorted(paths)}
        for ext, paths in sorted(grouped.items())
    ]


def unmatched_language_notes(files, pack_set: PackSet | None = None) -> list[str]:
    """LP-4 notices for the report's not_reviewed section."""
    notes = []
    for entry in unmatched_languages(files, pack_set):
        files_txt = ", ".join(entry["files"])
        notes.append(
            f"no pack matched for *{entry['extension']} ({entry['language']}) — "
            f"core standard only: {files_txt}"
        )
    return notes


def detect_frameworks(files, root: str | Path | None = None, pack_set: PackSet | None = None) -> list[str]:
    """Frameworks in use, from imports in the changed files and from
    manifests under ``root`` (LP-6). Only frameworks declared by a
    loaded pack are reported."""
    pack_set = pack_set or discover_packs(repo_root=root)
    declared: set[str] = set()
    for pack in pack_set.packs.values():
        declared.update(pack.frameworks)
    if not declared:
        return []
    texts: list[str] = []
    for f in files:
        texts.append(f.content if hasattr(f, "content") else "")
    if root:
        from .inputs import IGNORE_DIRS
        root_path = Path(root)
        manifest_hits: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(root_path):
            dirnames[:] = sorted(d for d in dirnames
                                 if d not in IGNORE_DIRS and not d.startswith("."))
            # Match by basename against the manifest patterns.
            for name in filenames:
                if any(fnmatch.fnmatch(name, pat) for pat in MANIFEST_NAMES):
                    manifest_hits.append(Path(dirpath) / name)
            if len(manifest_hits) > 50:
                break
        for manifest in manifest_hits[:50]:
            if manifest.is_file() and manifest.stat().st_size < 200_000:
                try:
                    texts.append(manifest.read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    continue
    blob = "\n".join(texts)
    found: set[str] = set()
    for fw in sorted(declared):
        patterns = FRAMEWORK_MARKERS.get(fw)
        if patterns:
            if any(re.search(p, blob) for p in patterns):
                found.add(fw)
        elif re.search(rf"\b{re.escape(fw)}\b", blob, re.IGNORECASE):
            found.add(fw)
    return sorted(found)


def filter_framework_findings(findings, detected_frameworks: list[str], pack_set: PackSet | None = None):
    """Drop findings whose rule applies only to a framework that is not
    detected (LP-6). Returns (kept, dropped_notes). Rules unknown to
    any pack, and rules with an empty ``applies_to``, are always kept."""
    pack_set = pack_set or discover_packs()
    detected = set(detected_frameworks or [])
    kept, notes = [], []
    for f in findings:
        rule = pack_set.rules.get(f.rule or "")
        if rule is None or not rule.applies_to:
            kept.append(f)
            continue
        if set(rule.applies_to) & detected:
            kept.append(f)
            continue
        notes.append(
            f"{f.id}: dropped — rule {f.rule} applies to "
            f"{', '.join(rule.applies_to)}, none detected in this change (LP-6)"
        )
    return kept, notes


def pack_prompt_section(pack_set: PackSet, matched_packs: list[str], detected_frameworks: list[str]) -> str:
    """Prompt section listing the active packs and their applicable rules.

    Framework rules whose ``applies_to`` names no detected framework
    are listed as not-applicable, so the model does not invent
    findings for them (LP-6). When no pack matched, the section says
    so (LP-4).
    """
    if not matched_packs:
        return ("Language packs: none matched this change — review against "
                "the core standard only (LP-4).")
    lines = ["Language packs active:"]
    for pid in matched_packs:
        pack = pack_set.packs.get(pid)
        if pack is None:
            continue
        lines.append(f"- {pid} v{pack.version} ({pack.layer})")
        applicable = []
        for rule_id, rule in sorted(pack.rules.items()):
            if rule.applies_to and not (set(rule.applies_to) & set(detected_frameworks)):
                continue
            applicable.append(f"{rule_id} [{rule.severity}]")
        if applicable:
            lines.append("  rules: " + "; ".join(applicable))
        skipped = [r for r, rule in sorted(pack.rules.items())
                   if rule.applies_to and not (set(rule.applies_to) & set(detected_frameworks))]
        if skipped:
            lines.append("  not applicable here (framework not detected): " + ", ".join(skipped))
    if detected_frameworks:
        lines.append("Frameworks detected: " + ", ".join(detected_frameworks) + ".")
    else:
        lines.append("Frameworks detected: none.")
    return "\n".join(lines)
