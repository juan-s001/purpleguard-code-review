"""Phase 2: SCA Engine — lockfile parsing, CycloneDX/SPDX SBOM generation, and offline OSV advisory matching."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

from purpleguard import __version__
from purpleguard.osv_sync import DEFAULT_OSV_CACHE_DIR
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


@dataclass(frozen=True)
class Component:
    ecosystem: str  # "PyPI", "npm", "Go", "crates.io"
    name: str
    version: str
    purl: str
    manifest_path: str
    line: int = 1


@dataclass(frozen=True)
class Advisory:
    advisory_id: str
    ecosystem: str
    package: str
    introduced: str
    fixed: str | None
    severity: Severity
    cwe: tuple[str, ...]
    summary: str
    exact_versions: tuple[str, ...] = ()


# Compact built-in offline baseline of well-known CVEs (OSV-compatible schema).
# Users can supply full local OSV JSON directories/bundles via --osv-db or purpleguard.toml.
_BUILTIN_ADVISORIES: tuple[Advisory, ...] = (
    Advisory(
        advisory_id="GHSA-8q59-q68h-6hv4",
        ecosystem="PyPI",
        package="pyyaml",
        introduced="0",
        fixed="5.4",
        severity=Severity.CRITICAL,
        cwe=("CWE-502",),
        summary="PyYAML arbitrary code execution via full_load/FullLoader.",
    ),
    Advisory(
        advisory_id="GHSA-g4mx-q9vg-27p4",
        ecosystem="PyPI",
        package="urllib3",
        introduced="0",
        fixed="1.26.18",
        severity=Severity.HIGH,
        cwe=("CWE-200",),
        summary="urllib3 leaks Cookie header on cross-origin redirects.",
    ),
    Advisory(
        advisory_id="GHSA-h75v-3vvj-5mfj",
        ecosystem="PyPI",
        package="jinja2",
        introduced="0",
        fixed="3.1.4",
        severity=Severity.MEDIUM,
        cwe=("CWE-79",),
        summary="Jinja2 XSS via xmlattr filter attribute injection.",
    ),
    Advisory(
        advisory_id="GHSA-35jh-r3h4-6jhm",
        ecosystem="npm",
        package="lodash",
        introduced="0",
        fixed="4.17.21",
        severity=Severity.HIGH,
        cwe=("CWE-94",),
        summary="Lodash command/template injection via template function.",
    ),
    Advisory(
        advisory_id="GHSA-xvch-5gv4-984h",
        ecosystem="npm",
        package="minimist",
        introduced="0",
        fixed="1.2.6",
        severity=Severity.CRITICAL,
        cwe=("CWE-1321",),
        summary="minimist prototype pollution vulnerability.",
    ),
    Advisory(
        advisory_id="GO-2024-2687",
        ecosystem="Go",
        package="golang.org/x/net",
        introduced="0",
        fixed="0.23.0",
        severity=Severity.HIGH,
        cwe=("CWE-400",),
        summary="golang.org/x/net HTTP/2 CONTINUATION flood denial of service.",
    ),
)

_PURL_TYPE = {
    "PyPI": "pypi",
    "npm": "npm",
    "Go": "golang",
    "crates.io": "cargo",
}


def make_purl(ecosystem: str, name: str, version: str) -> str:
    ptype = _PURL_TYPE.get(ecosystem, ecosystem.lower())
    return f"pkg:{ptype}/{name}@{version}"


_PEP440_RE = re.compile(
    r"""^\s*v?
    (?:(?P<epoch>\d+)!)?
    (?P<release>\d+(?:\.\d+)*)
    (?:
        [-._]?(?P<pre_l>alpha|beta|preview|pre|rc|a|b|c)[-._]?(?P<pre_n>\d+)?
        | [-._]?(?P<post_l>post|rev|r)[-._]?(?P<post_n>\d+)?
        | [-._]?(?P<dev_l>dev)[-._]?(?P<dev_n>\d+)?
        | -(?P<go_pre>[A-Za-z][A-Za-z0-9.\-]*)
    )?
    (?:\+[A-Za-z0-9_.\-]+)?
    \s*$""",
    re.IGNORECASE | re.VERBOSE,
)
_PRE_RANK = {
    "a": 0,
    "alpha": 0,
    "b": 1,
    "beta": 1,
    "c": 2,
    "pre": 2,
    "preview": 2,
    "rc": 2,
}
_SNAPSHOT_STALE_DAYS = 30


def _parsed_version_key(ver: str) -> tuple[int, tuple[int, ...], int, int, str]:
    """Return a stdlib-only sort key supporting PEP 440 (epoch, release, dev/pre/post, +local) and Go semver."""
    cleaned = ver.strip()
    m = _PEP440_RE.match(cleaned)
    if not m:
        nums = [int(p) for p in re.findall(r"\d+", cleaned.lstrip("vV"))]
        rel = tuple(nums) if nums else (0,)
        return (0, rel, 0, 0, "")

    epoch = int(m.group("epoch") or 0)
    raw_rel = [int(p) for p in m.group("release").split(".")]
    while len(raw_rel) > 1 and raw_rel[-1] == 0:
        raw_rel.pop()
    rel = tuple(raw_rel)

    if m.group("dev_l"):
        return (epoch, rel, -2, int(m.group("dev_n") or 0), "")
    if m.group("pre_l"):
        rank = _PRE_RANK.get(m.group("pre_l").lower(), 2)
        return (epoch, rel, -1, rank * 100000 + int(m.group("pre_n") or 0), "")
    if m.group("go_pre"):
        return (epoch, rel, -1, 0, m.group("go_pre").lower())
    if m.group("post_l"):
        return (epoch, rel, 1, int(m.group("post_n") or 0), "")
    return (epoch, rel, 0, 0, "")


def _is_version_affected(
    version: str,
    introduced: str,
    fixed: str | None,
    exact_versions: tuple[str, ...] = (),
) -> bool:
    if exact_versions:
        norm = version.strip().lstrip("vV")
        if any(norm == ev.strip().lstrip("vV") for ev in exact_versions):
            return True
        if not introduced and fixed is None:
            return False
    v = _parsed_version_key(version)
    intro = _parsed_version_key(introduced) if introduced else _parsed_version_key("0")
    if v < intro:
        return False
    if fixed is not None:
        return v < _parsed_version_key(fixed)
    return True


def _snapshot_age_days(snapshot_path: Path) -> tuple[str | None, int | None]:
    """Read optional `generated_at` ISO-8601 timestamp from an OSV snapshot envelope."""
    try:
        payload = json.loads(snapshot_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, None
    if not isinstance(payload, dict):
        return None, None
    gen = payload.get("generated_at")
    if not isinstance(gen, str) or not gen.strip():
        return None, None
    try:
        ts = datetime.fromisoformat(gen.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        age = max(0, int((datetime.now(timezone.utc) - ts).total_seconds() // 86400))
        return gen, age
    except ValueError:
        return gen, None


def _parse_requirements_txt(path: Path, rel_path: str) -> list[Component]:
    comps: list[Component] = []
    exact_re = re.compile(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:==|===)\s*([A-Za-z0-9_.\-+!]+)")
    range_re = re.compile(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:>=|<=|~=|!=|>|<)[\s]*([A-Za-z0-9_.\-+!]+)")
    for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        stripped = line.split("#", 1)[0].split(";", 1)[0].strip()
        if not stripped or stripped.startswith("-"):
            continue
        m_exact = exact_re.match(stripped)
        if m_exact:
            name, version = m_exact.group(1), m_exact.group(2)
            comps.append(
                Component(
                    ecosystem="PyPI",
                    name=name,
                    version=version,
                    purl=make_purl("PyPI", name.lower(), version),
                    manifest_path=rel_path,
                    line=lineno,
                )
            )
            continue
        m_range = range_re.match(stripped)
        if m_range:
            name, version = m_range.group(1), m_range.group(2)
            comps.append(
                Component(
                    ecosystem="PyPI",
                    name=name,
                    version=version,
                    purl=make_purl("PyPI", name.lower(), version),
                    manifest_path=rel_path,
                    line=lineno,
                )
            )
    return comps


def _parse_toml_lock_packages(path: Path, rel_path: str, ecosystem: str) -> list[Component]:
    """Parse poetry.lock or Cargo.lock [[package]] entries."""
    comps: list[Component] = []
    text = path.read_text(encoding="utf-8", errors="ignore")
    if tomllib is not None:
        try:
            data = tomllib.loads(text)
            for pkg in data.get("package", []):
                name = str(pkg.get("name", "")).strip()
                version = str(pkg.get("version", "")).strip()
                if name and version:
                    comps.append(
                        Component(
                            ecosystem=ecosystem,
                            name=name,
                            version=version,
                            purl=make_purl(ecosystem, name.lower(), version),
                            manifest_path=rel_path,
                            line=1,
                        )
                    )
            return comps
        except ValueError:
            pass
    return comps


def _parse_package_lock_json(path: Path, rel_path: str) -> list[Component]:
    comps: list[Component] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except ValueError:
        return comps

    seen: set[tuple[str, str]] = set()
    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, info in packages.items():
            if not pkg_path or not isinstance(info, dict):
                continue
            version = str(info.get("version", "")).strip()
            if not version:
                continue
            name = str(info.get("name", "")).strip()
            if not name and "node_modules/" in pkg_path:
                name = pkg_path.rsplit("node_modules/", 1)[-1]
            if name and (name, version) not in seen:
                seen.add((name, version))
                comps.append(
                    Component(
                        ecosystem="npm",
                        name=name,
                        version=version,
                        purl=make_purl("npm", name, version),
                        manifest_path=rel_path,
                        line=1,
                    )
                )
    elif isinstance(data.get("dependencies"), dict):
        for name, info in data["dependencies"].items():
            if not isinstance(info, dict):
                continue
            version = str(info.get("version", "")).strip()
            if name and version and (name, version) not in seen:
                seen.add((name, version))
                comps.append(
                    Component(
                        ecosystem="npm",
                        name=name,
                        version=version,
                        purl=make_purl("npm", name, version),
                        manifest_path=rel_path,
                        line=1,
                    )
                )
    return comps


def _parse_go_mod(path: Path, rel_path: str) -> list[Component]:
    comps: list[Component] = []
    line_re = re.compile(r"^\s*(?:require\s+)?([a-zA-Z0-9.\-_/]+)\s+(v[0-9][^\s/]*)")
    for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        stripped = line.split("//", 1)[0].strip()
        if not stripped or stripped.startswith(("module ", "go ", "replace ", "exclude ")):
            continue
        m = line_re.match(stripped)
        if m:
            mod, ver = m.group(1), m.group(2).lstrip("v")
            comps.append(
                Component(
                    ecosystem="Go",
                    name=mod,
                    version=ver,
                    purl=make_purl("Go", mod, ver),
                    manifest_path=rel_path,
                    line=lineno,
                )
            )
    return comps


def _parse_go_sum(path: Path, rel_path: str) -> list[Component]:
    comps: list[Component] = []
    seen: set[tuple[str, str]] = set()
    for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        mod = parts[0]
        ver_raw = parts[1].split("/", 1)[0].lstrip("v")
        if mod and ver_raw and (mod, ver_raw) not in seen:
            seen.add((mod, ver_raw))
            comps.append(
                Component(
                    ecosystem="Go",
                    name=mod,
                    version=ver_raw,
                    purl=make_purl("Go", mod, ver_raw),
                    manifest_path=rel_path,
                    line=lineno,
                )
            )
    return comps


def discover_components(target: Path, files: list[Path]) -> list[Component]:
    """Parse supported dependency manifests/lockfiles into normalized Components."""
    root = target.resolve()
    components: list[Component] = []
    seen_purls: set[tuple[str, str]] = set()

    for file_path in files:
        rel_path = (
            file_path.name
            if root.is_file()
            else file_path.resolve().relative_to(root).as_posix()
        )
        name = file_path.name.lower()
        found: list[Component] = []
        if name == "requirements.txt" or (name.startswith("requirements-") and name.endswith(".txt")):
            found = _parse_requirements_txt(file_path, rel_path)
        elif name == "poetry.lock":
            found = _parse_toml_lock_packages(file_path, rel_path, "PyPI")
        elif name == "cargo.lock":
            found = _parse_toml_lock_packages(file_path, rel_path, "crates.io")
        elif name == "package-lock.json":
            found = _parse_package_lock_json(file_path, rel_path)
        elif name == "go.mod":
            found = _parse_go_mod(file_path, rel_path)
        elif name == "go.sum":
            found = _parse_go_sum(file_path, rel_path)

        for comp in found:
            key = (comp.purl, comp.manifest_path)
            if key not in seen_purls:
                seen_purls.add(key)
                components.append(comp)

    return sorted(components, key=lambda c: (c.ecosystem, c.name.lower(), c.version))


def collect_manifest_warnings(target: Path, files: list[Path]) -> list[str]:
    """Return explicit warnings for skipped/unpinned/unparseable dependency manifests."""
    root = target.resolve()
    warnings: list[str] = []
    pinned_re = re.compile(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:==|===|>=|<=|~=|!=|>|<)")
    bare_re = re.compile(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*$")

    for file_path in files:
        rel_path = (
            file_path.name
            if root.is_file()
            else file_path.resolve().relative_to(root).as_posix()
        )
        name = file_path.name.lower()
        if name == "requirements.txt" or (name.startswith("requirements-") and name.endswith(".txt")):
            for lineno, line in enumerate(file_path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
                stripped = line.split("#", 1)[0].split(";", 1)[0].strip()
                if not stripped or stripped.startswith("-"):
                    continue
                if not pinned_re.match(stripped) and bare_re.match(stripped):
                    warnings.append(
                        f"WARNING: Unpinned dependency '{stripped}' skipped in {rel_path}:{lineno} (no version specifier)."
                    )
        elif name == "go.mod":
            for lineno, line in enumerate(file_path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
                stripped = line.split("//", 1)[0].strip()
                if stripped.startswith("replace "):
                    warnings.append(
                        f"WARNING: Skipped Go replace directive in {rel_path}:{lineno}."
                    )
        elif name == "package-lock.json":
            try:
                json.loads(file_path.read_text(encoding="utf-8", errors="ignore"))
            except ValueError as exc:
                warnings.append(f"WARNING: Could not parse {rel_path} as JSON: {exc}")
        elif name in ("poetry.lock", "cargo.lock") and tomllib is not None:
            try:
                tomllib.loads(file_path.read_text(encoding="utf-8", errors="ignore"))
            except ValueError as exc:
                warnings.append(f"WARNING: Could not parse {rel_path} as TOML: {exc}")

    return warnings


def _parse_osv_record(rec: dict[str, Any]) -> list[Advisory]:
    """Convert an OSV JSON record into one or more Advisory objects."""
    adv_id = str(rec.get("id", "")).strip()
    if not adv_id:
        return []
    summary = str(rec.get("summary") or rec.get("details") or f"Advisory {adv_id}").strip()
    db_spec = rec.get("database_specific") or {}
    sev_str = str(db_spec.get("severity", "high")).lower()
    if sev_str == "moderate":
        sev_str = "medium"
    try:
        severity = Severity.from_str(sev_str)
    except ValueError:
        severity = Severity.HIGH

    cwes = tuple(str(c) for c in db_spec.get("cwe_ids", [])) or ("CWE-1395",)
    out: list[Advisory] = []

    for affected in rec.get("affected", []) or []:
        pkg = affected.get("package") or {}
        eco = str(pkg.get("ecosystem", "")).strip()
        pkg_name = str(pkg.get("name", "")).strip().lower()
        if not eco or not pkg_name:
            continue
        ranges = affected.get("ranges", []) or []
        exact_vers = tuple(
            str(v).strip() for v in (affected.get("versions", []) or []) if str(v).strip()
        )
        for rng in ranges:
            introduced = "0"
            fixed: str | None = None
            for ev in rng.get("events", []) or []:
                if "introduced" in ev:
                    introduced = str(ev["introduced"])
                if "fixed" in ev:
                    fixed = str(ev["fixed"])
            out.append(
                Advisory(
                    advisory_id=adv_id,
                    ecosystem=eco,
                    package=pkg_name,
                    introduced=introduced,
                    fixed=fixed,
                    severity=severity,
                    cwe=cwes,
                    summary=summary,
                    exact_versions=exact_vers,
                )
            )
        if exact_vers and not ranges:
            out.append(
                Advisory(
                    advisory_id=adv_id,
                    ecosystem=eco,
                    package=pkg_name,
                    introduced="",
                    fixed=None,
                    severity=severity,
                    cwe=cwes,
                    summary=summary,
                    exact_versions=exact_vers,
                )
            )
    return out


def load_local_advisories(advisory_db: Path | None = None) -> list[Advisory]:
    """Load built-in offline advisories plus any local OSV JSON files/bundles."""
    advisories: list[Advisory] = list(_BUILTIN_ADVISORIES)
    if advisory_db is None or not advisory_db.exists():
        return advisories

    json_files = (
        [advisory_db]
        if advisory_db.is_file()
        else [p for p in sorted(advisory_db.rglob("*.json")) if p.name != "sync-manifest.json"]
    )
    for jf in json_files:
        try:
            payload = json.loads(jf.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        records = payload if isinstance(payload, list) else payload.get("advisories", [payload])
        for rec in records:
            if isinstance(rec, dict):
                advisories.extend(_parse_osv_record(rec))

    return advisories


def generate_sbom(
    components: list[Component],
    *,
    fmt: str = "cyclonedx",
    target_name: str = "project",
) -> str:
    """Generate a local CycloneDX 1.5 or SPDX 2.3 SBOM JSON document."""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if fmt.lower() == "spdx":
        doc = {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": target_name,
            "documentNamespace": f"https://purpleguard.local/spdx/{target_name}",
            "creationInfo": {
                "created": timestamp,
                "creators": [f"Tool: PurpleGuard-{__version__}"],
            },
            "packages": [
                {
                    "SPDXID": f"SPDXRef-Package-{idx}",
                    "name": c.name,
                    "versionInfo": c.version,
                    "downloadLocation": "NOASSERTION",
                    "externalRefs": [
                        {
                            "referenceCategory": "PACKAGE-MANAGER",
                            "referenceType": "purl",
                            "referenceLocator": c.purl,
                        }
                    ],
                }
                for idx, c in enumerate(components, start=1)
            ],
        }
        return json.dumps(doc, indent=2) + "\n"

    # Default: CycloneDX 1.5
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": [{"vendor": "PurpleGuard", "name": "purpleguard", "version": __version__}],
            "component": {"type": "application", "name": target_name},
        },
        "components": [
            {
                "type": "library",
                "name": c.name,
                "version": c.version,
                "purl": c.purl,
                "properties": [
                    {"name": "purpleguard:ecosystem", "value": c.ecosystem},
                    {"name": "purpleguard:manifest", "value": c.manifest_path},
                ],
            }
            for c in components
        ],
    }
    return json.dumps(bom, indent=2) + "\n"


_PYPI_IMPORT_ALIASES: dict[str, set[str]] = {
    "pyyaml": {"yaml"},
    "pillow": {"pil"},
    "scikit-learn": {"sklearn"},
    "beautifulsoup4": {"bs4"},
    "python-dateutil": {"dateutil"},
    "pyjwt": {"jwt"},
    "python-dotenv": {"dotenv"},
}


def _import_aliases_for(ecosystem: str, pkg_name: str) -> set[str]:
    norm = pkg_name.lower()
    aliases = {norm, norm.replace("-", "_")}
    if ecosystem.lower() == "pypi":
        aliases |= _PYPI_IMPORT_ALIASES.get(norm, set())
    return aliases


def discover_imported_packages(target: Path, files: list[Path]) -> dict[tuple[str, str], str]:
    """Scan source files for imported packages to support static SCA reachability.

    Returns a mapping of (ecosystem_lower, normalized_import_name) -> first_importing_rel_path.
    """
    root = target.resolve()
    imported: dict[tuple[str, str], str] = {}

    js_import_re = re.compile(r"""(?:from\s+["']([^"'./][^"']*)["']|require\s*\(\s*["']([^"'./][^"']*)["']\s*\))""")
    go_import_re = re.compile(r"""^\s*(?:[a-zA-Z_]\w*\s+)?"([a-zA-Z0-9.\-_]+/[a-zA-Z0-9.\-_/]+)"$""")
    rust_use_re = re.compile(r"""^\s*(?:pub\s+)?use\s+([a-zA-Z_][a-zA-Z0-9_]*)::""")

    for file_path in files:
        suffix = file_path.suffix.lower()
        rel_path = (
            file_path.name
            if root.is_file()
            else file_path.resolve().relative_to(root).as_posix()
        )
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if suffix == ".py":
            try:
                tree = ast.parse(text)
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0].lower()
                        imported.setdefault(("pypi", top), rel_path)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0].lower()
                    imported.setdefault(("pypi", top), rel_path)

        elif suffix in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
            for m in js_import_re.finditer(text):
                spec = m.group(1) or m.group(2) or ""
                if not spec:
                    continue
                pkg = "/".join(spec.split("/")[:2]) if spec.startswith("@") else spec.split("/")[0]
                imported.setdefault(("npm", pkg.lower()), rel_path)

        elif suffix == ".go":
            for line in text.splitlines():
                m_go = go_import_re.match(line)
                if m_go:
                    mod = m_go.group(1).lower()
                    imported.setdefault(("go", mod), rel_path)
                    # Also index 3-segment module root (e.g., golang.org/x/net)
                    parts = mod.split("/")
                    if len(parts) >= 3:
                        imported.setdefault(("go", "/".join(parts[:3])), rel_path)

        elif suffix == ".rs":
            for line in text.splitlines():
                m_rs = rust_use_re.match(line)
                if m_rs:
                    crate = m_rs.group(1).lower()
                    imported.setdefault(("crates.io", crate), rel_path)

    return imported


class SCAEngine(SecurityEngine):
    engine_id = "sca"
    status = EngineStatus.READY
    description = "Software Composition Analysis (offline OSV, static reachability & CycloneDX/SPDX SBOM)"

    def run(self, context: ScanContext) -> EngineResult:
        components = discover_components(context.target, context.files)
        bundled_snapshot = Path(__file__).resolve().parent.parent / "data" / "advisories.osv.json"
        effective_db = context.sca_advisory_db
        using_bundled_snapshot = False
        if effective_db is None:
            env_db = os.environ.get("PURPLEGUARD_OSV_DB")
            if env_db and Path(env_db).exists():
                effective_db = Path(env_db)
            elif DEFAULT_OSV_CACHE_DIR.is_dir() and any(DEFAULT_OSV_CACHE_DIR.glob("*.osv.json")):
                effective_db = DEFAULT_OSV_CACHE_DIR
            elif bundled_snapshot.is_file():
                effective_db = bundled_snapshot
                using_bundled_snapshot = True
        advisories = load_local_advisories(effective_db)
        imported = discover_imported_packages(context.target, context.files)

        by_pkg: dict[tuple[str, str], list[Advisory]] = {}
        for adv in advisories:
            by_pkg.setdefault((adv.ecosystem.lower(), adv.package.lower()), []).append(adv)

        findings: list[Finding] = []
        reachable_count = 0
        for comp in components:
            eco_lower = comp.ecosystem.lower()
            matches = by_pkg.get((eco_lower, comp.name.lower()), [])
            if not matches:
                continue

            # Determine static reachability via source imports
            importing_file: str | None = None
            for alias in _import_aliases_for(comp.ecosystem, comp.name):
                if (eco_lower, alias) in imported:
                    importing_file = imported[(eco_lower, alias)]
                    break
            is_reachable = importing_file is not None
            if is_reachable:
                reachable_count += 1

            seen_adv_ids: set[str] = set()
            for adv in matches:
                if adv.advisory_id in seen_adv_ids:
                    continue
                if not _is_version_affected(comp.version, adv.introduced, adv.fixed, adv.exact_versions):
                    continue
                seen_adv_ids.add(adv.advisory_id)
                rule_id = f"sca.{adv.advisory_id.lower()}"
                fix_hint = (
                    f"Upgrade {comp.name} from {comp.version} to >= {adv.fixed} (manual update; PurpleGuard never auto-bumps lockfiles)."
                    if adv.fixed
                    else f"No fixed version listed for {comp.name}@{comp.version}; review advisory {adv.advisory_id} and mitigate or replace."
                )
                reach_tag = (
                    f"[REACHABLE in {importing_file}]"
                    if is_reachable
                    else "[LOCKFILE-ONLY / reachability unverified]"
                )
                confidence = 0.98 if is_reachable else 0.72
                fp = compute_fingerprint(rule_id, comp.manifest_path, comp.purl)
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=f"Vulnerable dependency {comp.name}@{comp.version} ({adv.advisory_id})",
                        cwe=list(adv.cwe),
                        engines=["sca"],
                        severity=adv.severity,
                        confidence=confidence,
                        location=Location(
                            kind="dependency",
                            path=comp.manifest_path,
                            start_line=comp.line,
                            end_line=comp.line,
                            symbol="reachable" if is_reachable else "lockfile-only",
                            resource=comp.purl,
                        ),
                        evidence=[
                            Evidence(
                                engine="sca",
                                summary=f"{reach_tag} {adv.summary}",
                                snippet=f"{comp.name}=={comp.version} ({comp.purl})",
                            )
                        ],
                        remediation=Remediation(summary=fix_hint, rotate_first=False),
                        fingerprint=fp,
                    )
                )

        covered_packages = {(adv.ecosystem.lower(), adv.package.lower()) for adv in advisories}
        covered_comps = sum(
            1 for comp in components if (comp.ecosystem.lower(), comp.name.lower()) in covered_packages
        )
        uncovered_comps = len(components) - covered_comps
        notes = [
            f"Analyzed {len(components)} dependency component(s) offline ({reachable_count} reachable via imports)."
        ]
        if components:
            notes.append(
                f"Offline advisory coverage: {covered_comps}/{len(components)} component(s) covered by "
                f"{len(advisories)} loaded advisory record(s); {uncovered_comps} component(s) had no advisory "
                "entries in this offline DB."
            )
        notes.extend(collect_manifest_warnings(context.target, context.files))
        used_external_db = (
            effective_db is not None
            and effective_db.exists()
            and len(advisories) > len(_BUILTIN_ADVISORIES)
        )
        if using_bundled_snapshot and effective_db is not None:
            gen_at, age_days = _snapshot_age_days(effective_db)
            fresh_tag = f", generated_at={gen_at}" if gen_at else ""
            notes.append(
                f"Loaded {len(advisories)} advisory record(s) from the bundled offline OSV snapshot"
                f"{fresh_tag} (common PyPI/npm/Go/crates.io CVEs). For full ecosystem coverage, run `purpleguard osv-sync` or pass --osv-db <path>."
            )
            if age_days is not None and age_days > _SNAPSHOT_STALE_DAYS:
                notes.append(
                    f"WARNING: Bundled offline OSV snapshot is {age_days} days old (generated_at={gen_at}). "
                    "Run `purpleguard osv-sync` or refresh the snapshot for up-to-date CVE coverage."
                )
        elif used_external_db:
            notes.append(
                f"Loaded {len(advisories) - len(_BUILTIN_ADVISORIES)} offline OSV advisory record(s) from {effective_db}."
            )
        else:
            notes.append(
                f"WARNING: SCA is using only the minimal built-in advisory DB ({len(_BUILTIN_ADVISORIES)} advisories). "
                "Zero findings does NOT guarantee vulnerability-free dependencies; run `purpleguard osv-sync` or pass --osv-db <path> for full offline OSV coverage."
            )

        return EngineResult(
            engine_id=self.engine_id,
            status=self.status,
            findings=findings,
            notes=notes,
        )
