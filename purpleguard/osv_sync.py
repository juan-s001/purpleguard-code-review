"""Explicit opt-in offline OSV advisory bundle sync (`purpleguard osv-sync`).

`purpleguard scan` itself NEVER makes network calls. Operators who want full
offline dependency CVE coverage run `purpleguard osv-sync` once (or on a CI
cache schedule) to pull official OSV.dev bulk ecosystem zips into a local
directory (`~/.cache/purpleguard/osv` by default), compacted into fast
OSV-compatible JSON bundles that `SCAEngine` loads 100% offline.
"""

from __future__ import annotations

from datetime import datetime, timezone
import http.client
import io
import json
from pathlib import Path
from typing import Any
from urllib.parse import quote
import zipfile

DEFAULT_OSV_CACHE_DIR = Path.home() / ".cache" / "purpleguard" / "osv"
OSV_BULK_BASE_URL = "https://osv-vulnerabilities.storage.googleapis.com"

_ECOSYSTEM_ALIASES: dict[str, str] = {
    "pypi": "PyPI",
    "python": "PyPI",
    "npm": "npm",
    "node": "npm",
    "go": "Go",
    "golang": "Go",
    "crates.io": "crates.io",
    "crates": "crates.io",
    "cargo": "crates.io",
    "rust": "crates.io",
}

SUPPORTED_ECOSYSTEMS: tuple[str, ...] = ("PyPI", "npm", "Go", "crates.io")


def normalize_ecosystem(name: str) -> str:
    """Normalize user-provided ecosystem names to canonical OSV ecosystem IDs."""
    key = name.strip().lower()
    if key not in _ECOSYSTEM_ALIASES:
        supported = ", ".join(SUPPORTED_ECOSYSTEMS)
        raise ValueError(f"Unsupported OSV ecosystem {name!r}. Supported: {supported}")
    return _ECOSYSTEM_ALIASES[key]


def _compact_osv_record(rec: dict[str, Any]) -> dict[str, Any] | None:
    """Strip bulky references/credits while keeping all fields SCA needs for matching."""
    if rec.get("withdrawn"):
        return None
    adv_id = str(rec.get("id", "")).strip()
    if not adv_id:
        return None

    affected_out: list[dict[str, Any]] = []
    for aff in rec.get("affected", []) or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        eco = str(pkg.get("ecosystem", "")).strip()
        pkg_name = str(pkg.get("name", "")).strip()
        if not eco or not pkg_name:
            continue
        entry: dict[str, Any] = {"package": {"ecosystem": eco, "name": pkg_name}}
        if aff.get("ranges"):
            entry["ranges"] = aff["ranges"]
        if aff.get("versions"):
            entry["versions"] = aff["versions"]
        if "ranges" in entry or "versions" in entry:
            affected_out.append(entry)

    if not affected_out:
        return None

    db_spec = rec.get("database_specific") or {}
    compact_db_spec: dict[str, Any] = {}
    if db_spec.get("severity"):
        compact_db_spec["severity"] = db_spec["severity"]
    if db_spec.get("cwe_ids"):
        compact_db_spec["cwe_ids"] = db_spec["cwe_ids"]

    summary = str(rec.get("summary") or rec.get("details") or f"Advisory {adv_id}").strip()
    if len(summary) > 300:
        summary = summary[:297] + "..."

    return {
        "id": adv_id,
        "summary": summary,
        "database_specific": compact_db_spec,
        "affected": affected_out,
    }


def compact_osv_zip_bytes(zip_bytes: bytes) -> list[dict[str, Any]]:
    """Read OSV JSON records directly from an in-memory zip archive (zero disk zip-slip risk)."""
    advisories: list[dict[str, Any]] = []
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        for info in zf.infolist():
            if info.is_dir() or not info.filename.lower().endswith(".json"):
                continue
            try:
                raw = json.loads(zf.read(info.filename).decode("utf-8", errors="ignore"))
            except ValueError:
                continue
            if not isinstance(raw, dict):
                continue
            compact = _compact_osv_record(raw)
            if compact is not None:
                advisories.append(compact)
    return advisories


_OSV_HOST = "osv-vulnerabilities.storage.googleapis.com"


def _download_osv_zip(ecosystem: str, timeout: int = 60) -> tuple[str, bytes]:
    path = f"/{quote(ecosystem, safe='')}/all.zip"
    url = f"{OSV_BULK_BASE_URL}{path}"
    conn = http.client.HTTPSConnection(_OSV_HOST, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": "PurpleGuard-OSV-Sync/1.1"})
        resp = conn.getresponse()
        if resp.status != 200:
            raise OSError(f"HTTP {resp.status} fetching {url}")
        return url, resp.read()
    finally:
        conn.close()


def sync_osv_ecosystems(
    *,
    ecosystems: list[str],
    output_dir: Path = DEFAULT_OSV_CACHE_DIR,
    from_zip: Path | None = None,
    timeout: int = 60,
) -> dict[str, Any]:
    """Download (or import from local zip) OSV bulk advisories and write compact offline JSON bundles."""
    if not ecosystems:
        raise ValueError("At least one ecosystem must be specified.")
    canonical = [normalize_ecosystem(e) for e in ecosystems]
    if from_zip is not None and len(canonical) != 1:
        raise ValueError("--from-zip can only be used with a single ecosystem.")

    output_dir.mkdir(parents=True, exist_ok=True)
    synced_summary: dict[str, Any] = {
        "schema_version": "1.0",
        "synced_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "output_dir": str(output_dir),
        "ecosystems": {},
        "total_advisories": 0,
    }

    for eco in canonical:
        if from_zip is not None:
            if not from_zip.is_file():
                raise FileNotFoundError(f"Local OSV zip not found: {from_zip}")
            source = str(from_zip.resolve())
            raw_bytes = from_zip.read_bytes()
        else:
            source, raw_bytes = _download_osv_zip(eco, timeout=timeout)

        records = compact_osv_zip_bytes(raw_bytes)
        slug = eco.lower().replace(".", "_")
        bundle_path = output_dir / f"{slug}.osv.json"
        bundle_payload = {
            "schema_version": "1.0",
            "ecosystem": eco,
            "source": source,
            "synced_at": synced_summary["synced_at"],
            "advisory_count": len(records),
            "advisories": records,
        }
        bundle_path.write_text(json.dumps(bundle_payload, separators=(",", ":")), encoding="utf-8")
        synced_summary["ecosystems"][eco] = {
            "bundle": bundle_path.name,
            "advisory_count": len(records),
            "source": source,
        }
        synced_summary["total_advisories"] += len(records)

    manifest_path = output_dir / "sync-manifest.json"
    manifest_path.write_text(json.dumps(synced_summary, indent=2) + "\n", encoding="utf-8")
    return synced_summary
